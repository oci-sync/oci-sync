// SPDX-License-Identifier: Apache-2.0

package target

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	tpurl "github.com/aquasecurity/trivy/pkg/purl"
	trivyoci "github.com/aquasecurity/trivy/pkg/vex/oci"
	xhttp "github.com/aquasecurity/trivy/pkg/x/http"
	"github.com/google/uuid"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	sgbundle "github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sigstore/sigstore/pkg/signature"

	"ocisync/internal/attest"
	"ocisync/internal/signing"
	"ocisync/internal/signing/signtest"
	"ocisync/internal/vex"
)

func statement(t *testing.T, name string, subject ocispec.Descriptor, issued time.Time) []byte {
	t.Helper()
	raw, err := attest.Marshal(attest.Statement{
		Subject: []attest.Subject{{Name: name, Digest: map[string]string{"sha256": subject.Digest.Encoded()}}},
		Predicate: attest.Predicate{Admitted: true, Image: attest.Image{Repository: "team/app", Tag: "1.0", MediaType: subject.MediaType},
			Project: attest.Project{ID: uuid.New(), Slug: "team"}, Rule: attest.Rule{ID: uuid.New(), Version: 1},
			Source:    attest.Source{Registry: "up", Image: "docker.io/library/app", Tag: "1.0", Digest: subject.Digest.String()},
			Policy:    attest.Policy{Version: subject.Digest.String(), Risk: json.RawMessage(`{}`), Trust: attest.Trust{Version: subject.Digest.String()}},
			Gates:     []attest.Gate{{Gate: attest.GateScan, Passed: true, Reason: "scanned"}},
			Timestamp: issued, ValidUntil: issued.Add(time.Hour), OCISync: attest.OCISync{Version: "test"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// An attestation in both formats: its own referrer signed with Notation, and a
// cosign bundle. Both are found as clusters find them, with and without the
// Referrers API.
func TestAttest(t *testing.T) {
	ctx := context.Background()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := signtest.NewCA(t, "ca")
	chain, err := signing.ParseChain(ca.Year(k.Public(), "signer"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	signers := &signing.Signers{Backends: map[string]signing.Backend{signing.Vault: key{k}}}
	sk := signing.Key{Source: signing.Vault, Ref: "transit/k@1", Chain: chain}
	ns, err := signers.Signer(sk)
	if err != nil {
		t.Fatal(err)
	}
	pub, hint, err := signing.PublicKeyPEM(chain)
	if err != nil {
		t.Fatal(err)
	}
	for _, referrers := range []bool{true, false} {
		t.Run(map[bool]string{true: "referrers API", false: "fallback tag"}[referrers], func(t *testing.T) {
			reg, f := start(t, referrers)
			r, err := reg.Repo(ctx, "team/app")
			if err != nil {
				t.Fatal(err)
			}
			img := image(t, r, ocispec.MediaTypeImageManifest)
			issued := time.Now().UTC().Truncate(time.Second)
			st := statement(t, r.Name, img, issued)
			sig, err := signers.SignDSSE(ctx, sk, attest.PayloadType, st)
			if err != nil {
				t.Fatal(err)
			}
			b, err := attest.Bundle(st, sig, hint)
			if err != nil {
				t.Fatal(err)
			}
			got, err := r.Attest(ctx, img, Attestation{Statement: st, Issued: issued, Notation: ns, Chain: chain, Expiry: time.Hour, Bundle: b})
			if err != nil {
				t.Fatal(err)
			}
			if k := kinds(t, r, img); k[attest.ArtifactType] != 1 || k[attest.BundleType] != 1 {
				t.Errorf("referrers of the image: %v", k)
			}
			att := ocispec.Descriptor{MediaType: ocispec.MediaTypeImageManifest, Digest: digest.Digest(got.Statement)}
			if k := kinds(t, r, att); k["application/vnd.cncf.notary.signature"] != 1 {
				t.Errorf("referrers of the attestation: %v", k)
			}
			if err := r.Verify(ctx, got.Statement, got.Signature, chain); err != nil {
				t.Errorf("notation: %v", err)
			}
			// Attaching the same again changes nothing.
			again, err := r.Attest(ctx, img, Attestation{Statement: st, Issued: issued, Bundle: b})
			if err != nil || again.Bundle != got.Bundle {
				t.Errorf("again: %v %v", again, err)
			}
			verifyBundle(t, b, pub, img)
			if n, c := os.Getenv("OCISYNC_TEST_NOTATION"), os.Getenv("OCISYNC_TEST_COSIGN"); n != "" || c != "" {
				if !referrers {
					// olareg answers 405 where the API is missing. Clients fall back
					// to the tag on 404, which Distribution answers.
					f.set(func(w http.ResponseWriter, r *http.Request) bool {
						if strings.Contains(r.URL.Path, "/referrers/") {
							http.NotFound(w, r)
							return true
						}
						return false
					})
				}
				clis(t, f.Certificate().Raw, n, c, r.Name, img, got, ca.Cert.Raw, pub)
			}
		})
	}
}

// A signature that has expired verifies no more, at the strict level clusters
// use: this is what makes attestations short-lived.
func TestAttestExpires(t *testing.T) {
	ctx := context.Background()
	reg, _ := start(t, true)
	r, err := reg.Repo(ctx, "team/app")
	if err != nil {
		t.Fatal(err)
	}
	img := image(t, r, ocispec.MediaTypeImageManifest)
	s, chain := signer(t)
	got, err := r.Attest(ctx, img, Attestation{Statement: statement(t, r.Name, img, time.Now()), Issued: time.Now(), Notation: s, Chain: chain, Expiry: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * time.Second)
	if err := r.Verify(ctx, got.Statement, got.Signature, chain); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("an expired attestation: %v", err)
	}
}

// verifyBundle checks the bundle as cosign does with --key and without a
// transparency log, using Sigstore's own verifier.
func verifyBundle(t *testing.T, raw []byte, pub string, subject ocispec.Descriptor) {
	t.Helper()
	var b sgbundle.Bundle
	if err := b.UnmarshalJSON(raw); err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode([]byte(pub))
	pk, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	k, err := signature.LoadVerifier(pk, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	key := root.NewExpiringKey(k, time.Time{}, time.Time{})
	v, err := verify.NewVerifier(root.NewTrustedPublicKeyMaterial(func(string) (root.TimeConstrainedVerifier, error) { return key, nil }), verify.WithNoObserverTimestamps())
	if err != nil {
		t.Fatal(err)
	}
	d, _ := hex.DecodeString(subject.Digest.Encoded())
	if _, err := v.Verify(&b, verify.NewPolicy(verify.WithArtifactDigest("sha256", d), verify.WithKey())); err != nil {
		t.Errorf("the bundle does not verify: %v", err)
	}
}

// clis verifies with the real notation and cosign commands, as a person would.
func clis(t *testing.T, tlsCert []byte, notationBin, cosignBin, name string, img ocispec.Descriptor, got Attested, root []byte, pub string) {
	t.Helper()
	home := t.TempDir()
	write := func(p string, b []byte) string {
		p = filepath.Join(home, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	env := append(os.Environ(), "HOME="+home, "XDG_CONFIG_HOME="+filepath.Join(home, ".config"),
		"SSL_CERT_FILE="+write("tls.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsCert})))
	run := func(bin string, args ...string) string {
		cmd := exec.Command(bin, args...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Errorf("%s %s: %v\n%s", filepath.Base(bin), strings.Join(args, " "), err, out)
		}
		return string(out)
	}
	if notationBin != "" {
		write(".config/notation/truststore/x509/ca/company/root.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root}))
		// What the documentation gives for admitted images.
		write(".config/notation/trustpolicy.json", []byte(`{"version":"1.0","trustPolicies":[{"name":"admitted","registryScopes":["*"],
			"signatureVerification":{"level":"strict"},"trustStores":["ca:company"],"trustedIdentities":["*"]}]}`))
		run(notationBin, "verify", name+"@"+got.Statement)
	}
	if cosignBin != "" {
		key := write("cosign.pub", []byte(pub))
		out := run(cosignBin, "verify-attestation", "--key", key, "--type", attest.PredicateType, "--insecure-ignore-tlog=true", name+"@"+img.Digest.String())
		if !strings.Contains(out, `"payloadType":"application/vnd.in-toto+json"`) {
			t.Errorf("cosign printed no attestation:\n%s", out)
		}
	}
}

// Trivy's `--vex oci` finds the OpenVEX attestation among the image's
// referrers, whichever formats sign it, and leaves the admission attestation
// alone.
func TestVEXForTrivy(t *testing.T) {
	ctx := context.Background()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := signtest.NewCA(t, "ca")
	chain, err := signing.ParseChain(ca.Year(k.Public(), "signer"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	signers := &signing.Signers{Backends: map[string]signing.Backend{signing.Vault: key{k}}}
	sk := signing.Key{Source: signing.Vault, Ref: "transit/k@1", Chain: chain}
	ns, err := signers.Signer(sk)
	if err != nil {
		t.Fatal(err)
	}
	_, hint, _ := signing.PublicKeyPEM(chain)
	for name, formats := range map[string][2]bool{"notation": {true, false}, "cosign": {false, true}, "both": {true, true}, "none": {}} {
		t.Run(name, func(t *testing.T) {
			reg, f := start(t, true)
			r, err := reg.Repo(ctx, "team/app")
			if err != nil {
				t.Fatal(err)
			}
			img := image(t, r, ocispec.MediaTypeImageManifest)
			issued := time.Now().UTC().Truncate(time.Second)
			sign := func(raw []byte) Attestation {
				a := Attestation{Statement: raw, Issued: issued}
				if formats[0] {
					a.Notation, a.Chain, a.Expiry = ns, chain, time.Hour
				}
				if formats[1] {
					sig, err := signers.SignDSSE(ctx, sk, attest.PayloadType, raw)
					if err != nil {
						t.Fatal(err)
					}
					if a.Bundle, err = attest.Bundle(raw, sig, hint); err != nil {
						t.Fatal(err)
					}
				}
				return a
			}
			if formats != ([2]bool{}) {
				doc := vex.Document{Author: "OCI Sync, project team", Issued: issued, Statements: []vex.Statement{{Vuln: "CVE-2026-1001",
					Product: vex.Product(reg.Host, "team/app"), Components: []string{"pkg:apk/alpine/libssl3@3.1.0-r0"}, Status: vex.NotAffected,
					Justification: "vulnerable_code_not_in_execute_path", Detail: "No TLS listener.", Author: "olivia", Approvers: []string{"rene"},
					Created: issued, Expires: issued.AddDate(0, 1, 0)}}}
				raw, err := vex.InToto(r.Name, img.Digest.Encoded(), doc)
				if err != nil {
					t.Fatal(err)
				}
				a := sign(raw)
				a.ArtifactType, a.PredicateType = attest.PayloadType, vex.PredicateType
				if _, err := r.Attest(ctx, img, a); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := r.Attest(ctx, img, sign(statement(t, r.Name, img, issued))); err != nil && formats != ([2]bool{}) {
				t.Fatal(err)
			}
			// As trivy --cacert does: the transport comes with the context.
			pool := x509.NewCertPool()
			pool.AddCert(f.Certificate())
			tctx := xhttp.WithTransport(ctx, xhttp.NewTransport(xhttp.Options{CACerts: pool}))
			p, err := tpurl.FromString("pkg:oci/app@" + img.Digest.String() + "?repository_url=" + reg.Host + "/team/app")
			if err != nil {
				t.Fatal(err)
			}
			got, err := trivyoci.Discover(tctx, p, ftypes.RegistryOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if formats == ([2]bool{}) {
				if got != nil {
					t.Errorf("a VEX document where none was attached: %+v", got)
				}
				return
			}
			if got == nil || len(got.Statements) != 1 || got.Statements[0].Vulnerability.Name != "CVE-2026-1001" || got.Statements[0].Status != "not_affected" {
				t.Fatalf("%+v", got)
			}
			product := "pkg:oci/app@" + img.Digest.String() + "?arch=amd64&repository_url=" + reg.Host + "%2Fteam%2Fapp"
			if len(got.Matches("CVE-2026-1001", product, []string{"pkg:apk/alpine/libssl3@3.1.0-r0?arch=x86_64&distro=3.18.4"})) != 1 {
				t.Error("Trivy would not apply it to the image")
			}
		})
	}
}
