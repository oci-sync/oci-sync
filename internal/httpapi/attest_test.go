// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"slices"
	"testing"
	"time"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/santhosh-tekuri/jsonschema/v6"
	sgbundle "github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sigstore/sigstore/pkg/signature"

	"ocisync/internal/attest"
	"ocisync/internal/db/gen"
	"ocisync/internal/httpapi/oas"
	"ocisync/internal/scan/scantest"
	"ocisync/internal/signing"
	"ocisync/internal/signing/signtest"
)

// layer reads the one layer of a referrer.
func (o *oci) layer(t *testing.T, repo, manifest string) []byte {
	t.Helper()
	var m ocispec.Manifest
	if err := json.Unmarshal(o.fetch(t, repo+"/manifests/"+manifest), &m); err != nil || len(m.Layers) != 1 {
		t.Fatalf("%s: %v", manifest, err)
	}
	return []byte(o.fetch(t, repo+"/blobs/"+m.Layers[0].Digest.String()))
}

func (l *line) attestations(repo, dig string) []gen.Attestation {
	l.t.Helper()
	rows, err := l.store.AttestationsOf(bg, gen.AttestationsOfParams{Destination: repo, Subject: dig})
	if err != nil {
		l.t.Fatal(err)
	}
	return rows
}

// conforms checks a statement against the published schema.
func conforms(t *testing.T, raw []byte) {
	t.Helper()
	b, err := os.ReadFile("../../docs/attestation/admission-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	doc, _ := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	if err := c.AddResource("s.json", doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile("s.json")
	if err != nil {
		t.Fatal(err)
	}
	inst, _ := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err := s.Validate(inst); err != nil {
		t.Errorf("the statement does not conform to the schema: %v", err)
	}
}

// bundleVerifies checks a cosign bundle as `cosign verify-attestation --key`
// does without a transparency log.
func bundleVerifies(t *testing.T, raw []byte, chain []*x509.Certificate, subject string) error {
	t.Helper()
	pub, _, err := signing.PublicKeyPEM(chain)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode([]byte(pub))
	pk, _ := x509.ParsePKIXPublicKey(blk.Bytes)
	sv, err := signature.LoadVerifier(pk, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	key := root.NewExpiringKey(sv, time.Time{}, time.Time{})
	v, err := verify.NewVerifier(root.NewTrustedPublicKeyMaterial(func(string) (root.TimeConstrainedVerifier, error) { return key, nil }), verify.WithNoObserverTimestamps())
	if err != nil {
		t.Fatal(err)
	}
	var b sgbundle.Bundle
	if err := b.UnmarshalJSON(raw); err != nil {
		return err
	}
	d, _ := hex.DecodeString(subject[len("sha256:"):])
	_, err = v.Verify(&b, verify.NewPolicy(verify.WithArtifactDigest("sha256", d), verify.WithKey()))
	return err
}

// Every admission carries signed proof of why it was admitted. When an accepted
// risk it relied on is revoked, a new attestation says so and names the old one,
// which stays where it is.
func TestAttestations(t *testing.T) {
	l := newLine(t)
	l.feeds(opensslHigh)
	img := scantest.Image(t, scantest.Alpine())
	l.up.image(t, "team/app", "1.0", img)
	rule := l.create(l.spec("team/app", oas.Filter{}))
	repo, want := l.dest("team/app"), imgDigest(t, img)
	l.is(l.sync(rule)["1.0"], "blocked", "")
	if n, err := l.store.Pool.Query(bg, "SELECT FROM attestations"); err != nil || n.Next() {
		t.Fatal("a refused image has an attestation")
	}

	// A risk manager accepts the finding.
	risks := "/projects/" + l.project + "/risks"
	inbox := decode[[]oas.InboxItem](t, l.must(200, l.dave, "GET", risks+"/inbox", nil))
	if len(inbox) != 1 {
		t.Fatalf("%+v", inbox)
	}
	it := inbox[0]
	managers := []string{}
	for _, u := range []string{"rene", "rita"} {
		l.must(204, l.bg, "PUT", "/platform/risk-managers/"+l.project+"/"+u, nil)
		managers = append(managers, l.login(u))
	}
	accept := func(days int) string {
		t.Helper()
		req := oas.SubmitRiskRequest{RegistryId: it.RegistryId, Repository: it.Repository, Vuln: it.Vuln, Family: it.Family, Package: it.Package, Version: it.Version,
			Assessment: assess(func(a *oas.Assessment) { a.Justification = "The service has no TLS listener."; a.ExpiresOn = in(days) })}
		id := decode[oas.RiskRef](t, l.must(201, l.dave, "POST", risks, req)).RiskId.String()
		for _, m := range managers { // a second one, if the policy asks for it
			if s := decode[oas.RiskDetail](t, l.must(200, l.dave, "GET", risks+"/"+id, nil)).Entry.Status; s != "validated" {
				l.must(204, m, "POST", risks+"/"+id+"/decision", ok)
			}
		}
		return id
	}
	riskID := accept(20)
	l.is(l.sync(rule)["1.0"], "pushed", "")
	if got := l.internal.digest(t, repo, "1.0"); got != want {
		t.Fatalf("the internal registry has %q", got)
	}

	// --- what was attached, and what it says
	refs := l.internal.referrers(t, repo, want)
	if len(refs[attest.ArtifactType]) != 1 || len(refs[attest.BundleType]) != 1 {
		t.Fatalf("referrers: %v", refs)
	}
	rows := l.attestations(repo, want)
	if len(rows) != 1 {
		t.Fatalf("%d attestations on record", len(rows))
	}
	first := rows[0]
	key, _ := l.store.ActiveSigningKey(bg)
	expiry := in(20).Time.AddDate(0, 0, 1) // the end of the risk's last day: sooner than 30 days
	if !first.Admitted || first.KeyID == nil || *first.KeyID != key.ID || len(first.Risks) != 1 || first.Risks[0].String() != riskID || !first.ValidUntil.Equal(expiry) ||
		first.Manifest != refs[attest.ArtifactType][0].Digest.String() || first.Bundle != refs[attest.BundleType][0].Digest.String() {
		t.Errorf("%+v", first)
	}
	raw := l.internal.layer(t, repo, first.Manifest)
	if !bytes.Equal(raw, first.Statement) {
		t.Error("the registry holds another statement than the record")
	}
	conforms(t, raw)
	st, err := attest.Unmarshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	p := st.Predicate
	if st.Subject[0].Digest["sha256"] != want[len("sha256:"):] || st.Subject[0].Name != l.internal.host+"/"+repo {
		t.Errorf("subject %+v", st.Subject)
	}
	if !p.Admitted || p.Image.Tag != "1.0" || p.Project.ID.String() != l.project || p.Rule.ID != rule.Id || p.Rule.Version != 1 ||
		p.Source.Registry != "hub" || p.Source.Digest != want || p.Source.Tag != "1.0" || p.OCISync.Version == "" || p.Supersedes != nil || !p.ValidUntil.Equal(expiry) {
		t.Errorf("%+v", p)
	}
	gates := map[string]bool{}
	for _, g := range p.Gates {
		gates[g.Gate] = g.Passed && g.Reason != ""
	}
	if len(gates) != 3 || !gates[attest.GateScan] || !gates[attest.GateVulns] || !gates[attest.GateUpstream] {
		t.Errorf("gates %+v", p.Gates)
	}
	if len(p.Evidence) != 1 || p.Evidence[0].Digest != want || p.Evidence[0].ScanReport == nil || p.Evidence[0].ScanReport.Digest != refs[reportType][0].Digest.String() ||
		len(p.Evidence[0].SBOMs) != 1 || p.Evidence[0].SBOMs[0].Digest != refs["application/vnd.cyclonedx+json"][0].Digest.String() ||
		p.Evidence[0].SBOMs[0].MediaType != "application/vnd.cyclonedx+json" || len(refs["application/spdx+json"]) != 0 {
		t.Errorf("evidence %+v", p.Evidence)
	}
	if len(p.Risks) != 1 || p.Risks[0].CVE != it.Vuln || p.Risks[0].Justification != "The service has no TLS listener." || p.Risks[0].Requester != "dave" ||
		!slices.Contains(p.Risks[0].Approvers, "rene") || p.Risks[0].Expires != in(20).Time.Format(time.DateOnly) {
		t.Errorf("risks %+v", p.Risks)
	}
	// Signed, as clusters check it.
	if err := l.internal.admitted(t, repo, first.Manifest, l.ca, "first"); err != nil {
		t.Errorf("notation: %v", err)
	}
	if l.internal.admitted(t, repo, first.Manifest, signtest.NewCA(t, "other"), "") == nil {
		t.Error("another CA accepts the attestation")
	}
	chain, _ := signing.ParseStored(key.Chain)
	if err := bundleVerifies(t, l.internal.layer(t, repo, first.Bundle), chain, want); err != nil {
		t.Errorf("cosign: %v", err)
	}

	t.Run("nothing changed, nothing is issued", func(t *testing.T) {
		l.is(l.sync(rule)["1.0"], "pushed", "already up to date")
		if err := l.work.Pipeline.Reattest(bg); err != nil {
			t.Fatal(err)
		}
		if n := len(l.attestations(repo, want)); n != 1 {
			t.Errorf("%d attestations", n)
		}
	})

	t.Run("a revoked risk: a new attestation says so", func(t *testing.T) {
		l.must(204, managers[0], "POST", risks+"/"+riskID+"/decision", no)
		if err := l.work.Pipeline.Reattest(bg); err != nil {
			t.Fatal(err)
		}
		rows := l.attestations(repo, want)
		if len(rows) != 2 {
			t.Fatalf("%d attestations", len(rows))
		}
		old, cur := rows[0], rows[1]
		if old.SupersededAt == nil || old.SupersededReason != "an accepted risk it relied on expired or was revoked" ||
			cur.SupersededAt != nil || cur.Admitted || cur.Supersedes == nil || *cur.Supersedes != old.ID || len(cur.Risks) != 0 {
			t.Errorf("old %+v\nnew %+v", old, cur)
		}
		st, err := attest.Unmarshal(l.internal.layer(t, repo, cur.Manifest))
		if err != nil {
			t.Fatal(err)
		}
		conforms(t, cur.Statement)
		p := st.Predicate
		if p.Admitted || p.Supersedes == nil || p.Supersedes.Digest != old.StatementDigest || len(p.Risks) != 0 || p.Source.Digest != want {
			t.Errorf("%+v", p)
		}
		for _, g := range p.Gates {
			if g.Gate == attest.GateVulns && g.Passed {
				t.Errorf("%+v", g)
			}
		}
		// Nothing was deleted: the old one is there, and verifies until it expires.
		if n := len(l.internal.referrers(t, repo, want)[attest.ArtifactType]); n != 2 {
			t.Errorf("%d attestations in the registry", n)
		}
		if err := l.internal.admitted(t, repo, old.Manifest, l.ca, "first"); err != nil {
			t.Errorf("the old one: %v", err)
		}
		if l.internal.digest(t, repo, "1.0") != want {
			t.Error("the image was removed")
		}
		// A refusal is not renewed, nor issued again.
		if err := l.work.Pipeline.Reattest(bg); err != nil || len(l.attestations(repo, want)) != 2 {
			t.Errorf("%v", err)
		}
	})

	t.Run("accepted again: admitted again", func(t *testing.T) {
		again := accept(60)
		if err := l.work.Pipeline.Reattest(bg); err != nil {
			t.Fatal(err)
		}
		rows := l.attestations(repo, want)
		cur := rows[len(rows)-1]
		if len(rows) != 3 || !cur.Admitted || len(cur.Risks) != 1 || cur.Risks[0].String() != again || rows[1].SupersededReason != "it is admitted again" {
			t.Errorf("%d: %+v", len(rows), cur)
		}
		if !cur.ValidUntil.Equal(cur.IssuedAt.Add(30 * 24 * time.Hour)) {
			t.Errorf("valid until %v: 30 days are sooner than the risk's end", cur.ValidUntil)
		}
	})

	t.Run("no silent deletion", func(t *testing.T) {
		for _, sql := range []string{"DELETE FROM attestations", "UPDATE attestations SET statement = 'x'", "TRUNCATE attestations",
			"UPDATE attestations SET superseded_reason = 'other' WHERE superseded_at IS NOT NULL", "UPDATE attestations SET admitted = true"} {
			if _, err := l.store.Pool.Exec(bg, sql); err == nil {
				t.Errorf("%s: allowed", sql)
			}
			if err := l.asOwner(sql); err == nil {
				t.Errorf("%s: allowed to the owner", sql)
			}
		}
	})
}
