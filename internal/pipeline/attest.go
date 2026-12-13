// SPDX-License-Identifier: Apache-2.0

package pipeline

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/notaryproject/notation-go"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"ocisync/internal/attest"
	"ocisync/internal/db"
	"ocisync/internal/db/gen"
	"ocisync/internal/gate"
	"ocisync/internal/malware"
	"ocisync/internal/registry"
	"ocisync/internal/scan"
	"ocisync/internal/signing"
	"ocisync/internal/target"
	"ocisync/internal/version"
	"ocisync/internal/vex"
)

// Attestations configures the signed proof of each admission (US-03).
type Attestations struct {
	// Formats to sign in: a Notation signature on the attestation's own
	// referrer, a cosign bundle, or both.
	Notation, Cosign bool
	// Lifetime is how long an attestation is valid at most. Kyverno verifies at
	// most 50 attestations of an image, and one is added each time it is renewed.
	Lifetime time.Duration
}

func (a Attestations) on() bool { return (a.Notation || a.Cosign) && a.Lifetime > 0 }

// keyring is the active key, ready to sign.
type keyring struct {
	key      gen.SigningKey
	chain    []*x509.Certificate
	signing  signing.Key
	notation notation.Signer
	hint     string // names the key in cosign bundles
}

func (p *Pipeline) keyring(key gen.SigningKey) (*keyring, error) {
	chain, err := signing.ParseChain(key.Chain, time.Now())
	if err != nil {
		return nil, refused{"failed", "the active signing key cannot sign: " + err.Error()}
	}
	k := &keyring{key: key, chain: chain, signing: signing.Key{Source: key.Source, Ref: key.Ref, Chain: chain}}
	if k.notation, err = p.Signers.Signer(k.signing); err != nil {
		return nil, err
	}
	if p.Attest.on() && p.Attest.Cosign {
		if err := signing.CosignKey(chain); err != nil {
			return nil, refused{"failed", "attestations are configured to be signed for cosign, which needs an ECDSA P-256 signing key"}
		}
		if _, k.hint, err = signing.PublicKeyPEM(chain); err != nil {
			return nil, err
		}
	}
	return k, nil
}

// stored is a platform's findings that need an accepted risk, kept with its
// attestation: deciding again needs no scan, which may be gone by then.
type stored struct {
	Image    uuid.UUID      `json:"image"`
	Platform string         `json:"platform"`
	Findings []scan.Finding `json:"findings"`
	// Malware is what the malware gate decided on; nil while it is off.
	Malware *malware.Summary `json:"malware,omitempty"`
}

// judgement is what the gate saw when it said yes the last time.
type judgement struct {
	acc     acceptance
	found   map[uuid.UUID][]scan.Finding  // by image
	malware map[uuid.UUID]malware.Summary // by image; nil while it is off
}

// needy keeps the findings the gate asks an accepted risk for.
func needy(fs []scan.Finding) []scan.Finding {
	out := []scan.Finding{}
	for _, f := range fs {
		if f.Severity != scan.Medium && f.Severity != scan.Low {
			out = append(out, f)
		}
	}
	return out
}

// attested reports whether an image has an attestation that admits it, is
// signed with the active key in the formats configured now, is valid, and is
// in the registry. While signing is off, an unsigned one will do, and so does
// a signed one that is still valid.
func (p *Pipeline) attested(ctx context.Context, repo *target.Repo, pl *plan, d ocispec.Descriptor) (bool, error) {
	if !p.Attest.on() {
		return true, nil
	}
	a, err := p.Store.CurrentAttestation(ctx, gen.CurrentAttestationParams{Destination: pl.dest, Subject: d.Digest.String()})
	if db.IsNotFound(err) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if !a.Admitted || !time.Now().Before(a.ValidUntil) {
		return false, nil
	}
	if pl.sign && (a.KeyID == nil || *a.KeyID != pl.key.ID || p.Attest.Notation != (a.Manifest != "") || p.Attest.Cosign != (a.Bundle != "")) {
		return false, nil
	}
	for _, m := range []string{a.Manifest, a.Signature, a.Bundle, a.VexManifest, a.VexSignature, a.VexBundle} {
		if m == "" {
			continue
		}
		if have, err := repo.Digest(ctx, m); err != nil || have != m {
			return false, err
		}
	}
	return true, nil
}

// admit attests that a manifest that gets a tag passed every gate.
func (p *Pipeline) admit(ctx context.Context, q *gen.Queries, repo *target.Repo, k *keyring, pl *plan, e entry, j judgement) error {
	rows := slices.DeleteFunc(slices.Clone(pl.imageRows), func(r gen.Image) bool { return r.Digest != e.desc.Digest.String() })
	if len(rows) == 0 {
		rows = pl.imageRows // an index: all of its platforms
	}
	var plats []stored
	evidence := []attest.Evidence{}
	for _, r := range rows {
		st := stored{Image: r.ID, Platform: r.Platform, Findings: needy(j.found[r.ID])}
		if m, ok := j.malware[r.ID]; ok {
			st.Malware = &m
		}
		plats = append(plats, st)
		if ev, ok := pl.evidence[r.Digest]; ok {
			evidence = append(evidence, ev)
		}
	}
	conn, err := registry.Decode(pl.reg.Connection)
	if err != nil {
		return err
	}
	scanned := fmt.Sprintf("%d platform(s) scanned completely, with databases recent enough", len(rows))
	if rows[0].Platform == "chart" {
		scanned = "the chart was rendered and checked"
	}
	upstream := "no trust policy applies to it"
	if pl.upstream != "" {
		upstream = pl.upstream
	}
	pred := attest.Predicate{
		Image:    attest.Image{Repository: pl.dest, Tag: e.tag, MediaType: e.desc.MediaType},
		Project:  attest.Project{ID: pl.rule.ProjectID, Slug: pl.slug},
		Rule:     attest.Rule{ID: pl.rule.ID, Version: pl.rule.Version},
		Source:   attest.Source{Registry: pl.reg.Alias, Image: registry.Image(conn, pl.item.Repository), Tag: pl.item.Tag, Digest: pl.item.Digest, Repackaged: pl.repackaged},
		Policy:   attest.Policy{Trust: attest.Trust{Version: "sha256:" + pl.trust, Policies: pl.trustNames}},
		Gates:    []attest.Gate{{Gate: attest.GateScan, Passed: true, Reason: scanned}, {Gate: attest.GateVulns}, {Gate: attest.GateUpstream, Passed: true, Reason: upstream}},
		Evidence: evidence,
	}
	prev, err := q.LockCurrentAttestation(ctx, gen.LockCurrentAttestationParams{Destination: pl.dest, Subject: e.desc.Digest.String()})
	var old *gen.Attestation
	if err == nil {
		old = &prev
	} else if !db.IsNotFound(err) {
		return err
	}
	_, err = p.issue(ctx, q, repo, k, issue{project: pl.rule.ProjectID, registry: pl.reg.ID, repository: pl.item.Repository, dest: pl.dest,
		subject: e.desc, pred: pred, platforms: plats, acc: j.acc, prev: old, reason: "admitted again", always: true})
	return err
}

// issue is one attestation to write.
type issue struct {
	project, registry uuid.UUID
	repository, dest  string
	subject           ocispec.Descriptor
	// pred is everything but the decision on vulnerabilities, the dates and
	// what it supersedes.
	pred      attest.Predicate
	platforms []stored
	acc       acceptance
	prev      *gen.Attestation
	reason    string
	// always issues; otherwise only when attest.Due says so.
	always bool
}

// issue decides on vulnerabilities as things are now, signs, pushes and
// records an attestation, and marks the one it replaces as superseded. With no
// keyring, signing is off: it is attached unsigned, and says so.
func (p *Pipeline) issue(ctx context.Context, q *gen.Queries, repo *target.Repo, k *keyring, x issue) (bool, error) {
	vulns, ids := decide(x.platforms, x.acc)
	risks, rows, err := riskDetails(ctx, q, ids)
	if err != nil {
		return false, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	var certEnd time.Time
	var keyID *uuid.UUID
	if k != nil {
		_, certEnd = signing.Validity(k.chain)
		keyID = &k.key.ID
	}
	valid := attest.ValidUntil(now, p.Attest.Lifetime, risks, certEnd)
	pred := x.pred
	for i := range pred.Gates {
		if pred.Gates[i].Gate == attest.GateVulns {
			pred.Gates[i] = vulns
		}
	}
	// The malware gate, on what was stored with the platforms, and the overrides
	// as they are now. It is part of the decision when it was when admitted.
	var overIDs []uuid.UUID
	refusal := ""
	pred.Gates = slices.DeleteFunc(pred.Gates, func(g attest.Gate) bool { return g.Gate == attest.GateMalware })
	pred.MalwareOverrides = nil
	mal, err := p.malwareNow(ctx, q)
	if err != nil {
		return false, err
	}
	if !mal.on() {
		// Switched off since: the decision no longer depends on it.
		for i := range x.platforms {
			x.platforms[i].Malware = nil
		}
	}
	if sums := malwareSummaries(x.platforms); sums != nil {
		// The newest results: a later scan may have found what the one before
		// did not. Then the attestation is not renewed as an admission.
		if sums, err = freshMalware(ctx, q, x.platforms); err != nil {
			return false, err
		}
		ov, err := p.overridesOf(ctx, q, x.project)
		if err != nil {
			return false, err
		}
		o := ov.decide(sums)
		pred.Gates = append(pred.Gates, malwareGate(o))
		overIDs = o.Overrides
		if pred.MalwareOverrides, err = overrideDetails(ctx, q, overIDs); err != nil {
			return false, err
		}
		for _, d := range pred.MalwareOverrides {
			day, err := time.Parse(time.DateOnly, d.Expires)
			if end := day.AddDate(0, 0, 1); err == nil && end.Before(valid) {
				valid = end
			}
		}
		if !o.Passed {
			refusal = "malware was found, or a malware override it relied on expired or was revoked"
		}
	}
	if overIDs == nil {
		overIDs = []uuid.UUID{}
	}
	if !valid.After(now.Add(time.Minute)) {
		return false, refused{"failed", "an attestation would expire at once: an accepted risk, a malware override or the signing certificate ends now"}
	}
	pred.Admitted = !slices.ContainsFunc(pred.Gates, func(g attest.Gate) bool { return !g.Passed })
	pred.Signed = k != nil
	reason := x.reason
	if x.prev != nil && !x.always {
		due, why := attest.Due(attest.Current{Admitted: x.prev.Admitted, Risks: x.prev.Risks, Overrides: x.prev.MalwareOverrides, Key: orNil(x.prev.KeyID), ValidUntil: x.prev.ValidUntil},
			attest.Next{Admitted: pred.Admitted, Risks: ids, Overrides: overIDs, Refusal: refusal, Key: orNil(keyID), ValidUntil: valid}, now, p.Attest.Lifetime)
		if !due {
			return false, nil
		}
		reason = why
	}
	risk, err := json.Marshal(x.acc.pol)
	if err != nil {
		return false, err
	}
	pred.Policy = policyOf(risk, strings.TrimPrefix(pred.Policy.Trust.Version, "sha256:"), pred.Policy.Trust.Policies)
	pred.Risks, pred.Timestamp, pred.ValidUntil, pred.Supersedes = risks, now, valid, nil
	pred.OCISync.Version = version.Version
	if x.prev != nil {
		pred.Supersedes = &attest.Supersedes{Digest: x.prev.StatementDigest, Reason: reason}
	}
	// The accepted risks, as OpenVEX for scanners: signed the same way, valid as
	// long, and named in the admission attestation, which is attached after it.
	var vexGot target.Attested
	if len(rows) > 0 {
		raw, err := vex.InToto(repo.Name, x.subject.Digest.Encoded(), p.vexDocument(x.dest, rows, now))
		if err != nil {
			return false, err
		}
		a, err := p.sign(ctx, k, raw, now, valid)
		if err != nil {
			return false, err
		}
		a.ArtifactType, a.PredicateType = attest.PayloadType, vex.PredicateType
		if vexGot, err = repo.Attest(ctx, x.subject, a); err != nil {
			return false, fmt.Errorf("attaching the VEX attestation: %w", err)
		}
		pred.VEX = &attest.Ref{MediaType: attest.PayloadType, Digest: digest.FromBytes(raw).String()}
	}
	raw, err := attest.Marshal(attest.Statement{Subject: []attest.Subject{{Name: repo.Name, Digest: map[string]string{"sha256": x.subject.Digest.Encoded()}}}, Predicate: pred})
	if err != nil {
		return false, err
	}
	a, err := p.sign(ctx, k, raw, now, valid)
	if err != nil {
		return false, err
	}
	got, err := repo.Attest(ctx, x.subject, a)
	if err != nil {
		return false, fmt.Errorf("attesting: %w", err)
	}
	var supersedes *uuid.UUID
	if x.prev != nil {
		supersedes = &x.prev.ID
		if err := q.SupersedeAttestation(ctx, gen.SupersedeAttestationParams{ID: x.prev.ID, SupersededReason: reason}); err != nil {
			return false, err
		}
	}
	findings, err := json.Marshal(x.platforms)
	if err != nil {
		return false, err
	}
	if ids == nil {
		ids = []uuid.UUID{}
	}
	_, err = q.AddAttestation(ctx, gen.AddAttestationParams{ProjectID: x.project, RegistryID: x.registry, Repository: x.repository, Destination: x.dest,
		Subject: x.subject.Digest.String(), Statement: raw, StatementDigest: digest.FromBytes(raw).String(), Admitted: pred.Admitted, Risks: ids,
		Findings: findings, KeyID: keyID, Manifest: got.Statement, Signature: got.Signature, Bundle: got.Bundle, IssuedAt: now, ValidUntil: valid, Supersedes: supersedes,
		VexManifest: vexGot.Statement, VexSignature: vexGot.Signature, VexBundle: vexGot.Bundle, MalwareOverrides: overIDs})
	return err == nil, err
}

func orNil(id *uuid.UUID) uuid.UUID {
	if id == nil {
		return uuid.Nil
	}
	return *id
}

// sign prepares an in-toto statement in the configured formats, to expire
// when the attestation does. With no keyring, it is left unsigned.
func (p *Pipeline) sign(ctx context.Context, k *keyring, raw []byte, now, valid time.Time) (target.Attestation, error) {
	a := target.Attestation{Statement: raw, Issued: now, Unsigned: k == nil}
	if k == nil {
		return a, nil
	}
	if p.Attest.Cosign {
		sig, err := p.Signers.SignDSSE(ctx, k.signing, attest.PayloadType, raw)
		if err != nil {
			return a, fmt.Errorf("signing the attestation: %w", err)
		}
		if a.Bundle, err = attest.Bundle(raw, sig, k.hint); err != nil {
			return a, err
		}
	}
	if p.Attest.Notation {
		// Notation counts from when it signs, in whole seconds.
		a.Notation, a.Chain, a.Expiry = k.notation, k.chain, time.Until(valid).Truncate(time.Second)
	}
	return a, nil
}

// vexDocument says, for the accepted risks an admission relies on, what VEX
// says: the image, by repository, and the packages.
func (p *Pipeline) vexDocument(dest string, rows []gen.AcceptedRiskDetailsRow, now time.Time) vex.Document {
	slug, _, _ := strings.Cut(dest, "/")
	d := vex.Document{Author: "OCI Sync, project " + slug, Issued: now}
	for _, r := range rows {
		s := vex.Statement{Vuln: r.Vuln, Product: vex.Product(p.Target.Host, dest), Components: components(r), Status: r.Status, Justification: r.VexJustification,
			Detail: r.Justification, Treatment: r.Treatment, Mitigations: r.Mitigations, Fixed: r.Fixed, Author: r.Requester, Approvers: r.Approvers,
			Created: r.CreatedAt, Expires: r.ExpiresOn}
		if r.DecidedAt != nil {
			s.Updated = *r.DecidedAt
		}
		d.Statements = append(d.Statements, s)
	}
	return d
}

// components are an entry's purls; one made before they were recorded gets
// them from the finding.
func components(r gen.AcceptedRiskDetailsRow) []string {
	if len(r.Components) > 0 {
		return r.Components
	}
	return []string{vex.Fallback(r.Family, r.Package, r.Version)}
}

// freshMalware is malwareSummaries from the newest results, and kept in the
// platforms, so that the attestation stores what it decided on.
func freshMalware(ctx context.Context, q *gen.Queries, plats []stored) ([]malware.Summary, error) {
	var ids []uuid.UUID
	for _, s := range plats {
		if s.Malware != nil {
			ids = append(ids, s.Image)
		}
	}
	now, err := malwareOf(ctx, q, ids)
	if err != nil {
		return nil, err
	}
	for i := range plats {
		if m, ok := now[plats[i].Image]; ok && plats[i].Malware != nil {
			plats[i].Malware = &m
		}
	}
	return malwareSummaries(plats), nil
}

// malwareSummaries are the platforms' malware summaries; nil when none was
// scanned for malware.
func malwareSummaries(plats []stored) []malware.Summary {
	var out []malware.Summary
	for _, s := range plats {
		if s.Malware != nil {
			out = append(out, *s.Malware)
		}
	}
	return out
}

// decide is the gate on vulnerabilities, on stored findings, and the
// accepted risks it relies on.
func decide(plats []stored, acc acceptance) (attest.Gate, []uuid.UUID) {
	in := gate.Input{Accepted: func(f scan.Finding) bool {
		_, ok := acc.covering(f)
		return ok
	}}
	var ids []uuid.UUID
	seen := map[gate.Key]bool{}
	for _, s := range plats {
		in.Platforms = append(in.Platforms, gate.Platform{Scanned: true, Findings: s.Findings})
		for _, f := range s.Findings {
			seen[gate.KeyOf(f)] = true
			if id, ok := acc.covering(f); ok {
				ids = append(ids, id)
			}
		}
	}
	slices.SortFunc(ids, func(a, b uuid.UUID) int { return strings.Compare(a.String(), b.String()) })
	ids = slices.Compact(ids)
	d := gate.Decide(in)
	g := attest.Gate{Gate: attest.GateVulns, Passed: d.Passed}
	switch {
	case !d.Passed && len(d.Blocking) > 0:
		g.Reason = fmt.Sprintf("%d Critical, High or unrated finding(s) without a valid accepted risk", len(d.Blocking))
	case !d.Passed:
		g.Reason = strings.Join(d.Incomplete, "; ")
	case len(seen) == 0:
		g.Reason = "no Critical, High or unrated finding"
	default:
		g.Reason = fmt.Sprintf("%d Critical, High or unrated finding(s), each covered by a validated accepted risk", len(seen))
	}
	return g, ids
}

func riskDetails(ctx context.Context, q *gen.Queries, ids []uuid.UUID) ([]attest.Risk, []gen.AcceptedRiskDetailsRow, error) {
	if len(ids) == 0 {
		return []attest.Risk{}, nil, nil
	}
	rows, err := q.AcceptedRiskDetails(ctx, ids)
	if err != nil {
		return nil, nil, err
	}
	out := []attest.Risk{}
	for _, r := range rows {
		out = append(out, attest.Risk{ID: r.ID, CVE: r.Vuln, Family: r.Family, Package: r.Package, Version: r.Version, Severity: scan.Severity(r.Severity).String(),
			KEV: r.Kev, Status: r.Status, VEXJustification: r.VexJustification, Components: components(r), Justification: r.Justification, Requester: r.Requester,
			Approvers: r.Approvers, Expires: r.ExpiresOn.Format(time.DateOnly)})
	}
	return out, rows, nil
}

// policyOf names the policies a decision was made under. Its version changes
// whenever the risk policy or a trust policy in scope does.
func policyOf(risk []byte, trust string, names []string) attest.Policy {
	h := sha256.New()
	h.Write(risk)
	h.Write([]byte("\n" + trust))
	if names == nil {
		names = []string{}
	}
	return attest.Policy{Version: "sha256:" + hex.EncodeToString(h.Sum(nil)), Risk: risk, Trust: attest.Trust{Version: "sha256:" + trust, Policies: names}}
}

// Reattest renews attestations before they expire, and replaces them when what
// they say changed: an accepted risk expired or was revoked or renewed, or the
// key was rotated. Images that left the internal registry are left alone.
// While signing is off they are renewed unsigned.
func (p *Pipeline) Reattest(ctx context.Context) error {
	k, ok, err := p.attestKeyring(ctx)
	if err != nil || !ok {
		return err
	}
	after := gen.AttestationsToCheckParams{}
	failed := 0
	for {
		rows, err := p.Store.AttestationsToCheck(ctx, after)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			break
		}
		for _, r := range rows {
			after.AfterDestination, after.AfterSubject = r.Destination, r.Subject
			_, err := p.reattest(ctx, k, r.Destination, r.Subject)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(err, errRotated) {
				return nil // the next run uses the new key
			}
			if err != nil {
				failed++
				slog.ErrorContext(ctx, "attestation not renewed", "image", r.Destination+"@"+r.Subject, "reason", registry.Reason(err))
			}
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d attestation(s) could not be renewed", failed)
	}
	return nil
}

// attestKeyring is what attestations are signed with now: none while signing
// is off. Not ok: nothing is attested, or signing is on and no key is active.
func (p *Pipeline) attestKeyring(ctx context.Context) (*keyring, bool, error) {
	if !p.Attest.on() {
		return nil, false, nil
	}
	set, err := p.Store.PlatformSettings(ctx)
	if err != nil || !set.SignImages {
		return nil, err == nil, err
	}
	key, err := p.Store.ActiveSigningKey(ctx)
	if db.IsNotFound(err) {
		return nil, false, nil
	} else if err != nil {
		return nil, false, err
	}
	k, err := p.keyring(key)
	return k, err == nil, err
}

// reattest issues an image's attestation again when attest.Due says so. It
// reports whether it did.
func (p *Pipeline) reattest(ctx context.Context, k *keyring, dest, subject string) (issued bool, err error) {
	repo, err := p.Target.Repo(ctx, dest)
	if err != nil {
		return false, err
	}
	err = p.Store.InTxRaw(ctx, func(_ pgx.Tx, q *gen.Queries) error {
		if err := q.LockSigningShared(ctx); err != nil {
			return err
		}
		if set, err := q.PlatformSettings(ctx); err != nil || set.SignImages != (k != nil) {
			return errRotated
		}
		if a, err := q.ActiveSigningKey(ctx); k != nil && (err != nil || a.ID != k.key.ID) {
			return errRotated
		}
		cur, err := q.LockCurrentAttestation(ctx, gen.LockCurrentAttestationParams{Destination: dest, Subject: subject})
		if db.IsNotFound(err) {
			return nil // a push replaced it meanwhile
		} else if err != nil {
			return err
		}
		st, err := attest.Unmarshal(cur.Statement)
		if err != nil {
			return err
		}
		var plats []stored
		if err := json.Unmarshal(cur.Findings, &plats); err != nil {
			return err
		}
		d, ok, err := repo.Describe(ctx, subject)
		if err != nil || !ok {
			return err // gone: Reconcile records that
		}
		// Nobody revokes what this relies on until it is written.
		if err := q.ShareRisks(ctx, gen.ShareRisksParams{ProjectID: cur.ProjectID, RegistryID: cur.RegistryID, Repository: cur.Repository}); err != nil {
			return err
		}
		var in gate.Input
		acc, err := p.accept(ctx, q, cur.ProjectID, cur.RegistryID, cur.Repository, &in)
		if err != nil {
			return err
		}
		issued, err = p.issue(ctx, q, repo, k, issue{project: cur.ProjectID, registry: cur.RegistryID, repository: cur.Repository, dest: dest,
			subject: d, pred: st.Predicate, platforms: plats, acc: acc, prev: &cur})
		return err
	})
	return issued, err
}
