// SPDX-License-Identifier: Apache-2.0

//go:build e2e

package e2e

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"ocisync/internal/attest"
	"ocisync/internal/scan/scantest"
)

// TestEvaluation is the minimal setup of US-C2: PostgreSQL and a registry, and
// nothing else. The administrator is the only account; its password is in the
// API's log. An image is admitted unsigned. Then signing is switched on in the
// builder's configuration, with a key file, and a backfill signs what was
// admitted, which notation verifies.
func TestEvaluation(t *testing.T) {
	var s stack
	var f *files
	if os.Getenv("OCISYNC_E2E") == "local" {
		s, f = newLocal(t)
	} else {
		s, f = newContainers(t)
	}
	w := &world{stack: s, t: t, f: f, caKey: f.key}
	s.prepare(f)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: subject("Signing CA"), NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().AddDate(5, 0, 0),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, f.key.Public(), f.key)
	must(t, err)
	w.ca, _ = x509.ParseCertificate(der)

	w.publishDB("aquasec/trivy-db", "2", "application/vnd.aquasec.trivy.db.layer.v1.tar+gzip", scantest.TrivyDB(t, time.Now().Add(-time.Hour)))
	w.publishDB("aquasec/trivy-java-db", "1", "application/vnd.aquasec.trivy.javadb.layer.v1.tar+gzip", scantest.JavaDB(t, time.Now().Add(-time.Hour), "g", "a", "1", "x")+"/java-db")
	w.publishBlob("aquasec/trivy-checks", "2", "application/vnd.cncf.openpolicyagent.layer.v1.tar+gzip", scantest.Checks(t, nil))
	clean := w.push("library/clean:1.0", scantest.Image(t, scantest.Alpine()))

	// --- the platform, with every switch off
	pair := s.run(nil, "keygen")
	half := func(k string) string {
		m := regexp.MustCompile(k + `=(\S+)`).FindStringSubmatch(pair)
		if m == nil {
			t.Fatal("no " + k)
		}
		return m[1]
	}
	in := s.dir()
	s.run(env(M{"DATABASE_URL": s.databaseURL(true)}), "migrate", "e2e_app")
	apiLog := s.start("api", env(M{"DATABASE_URL": s.databaseURL(false), "REGISTRY_HOST": s.internal().inside, "HPKE_PUBLIC_KEY": half("OCISYNC_HPKE_PUBLIC_KEY"),
		"TLS_CERT": in + "/tls.pem", "TLS_KEY": in + "/tls.key"}))
	builder := env(M{"DATABASE_URL": s.databaseURL(false), "REGISTRY_HOST": s.internal().inside, "HPKE_PRIVATE_KEY": half("OCISYNC_HPKE_PRIVATE_KEY"),
		"REGISTRY_USER": "oci-sync", "REGISTRY_PASSWORD_FILE": in + "/registry.pw", "REGISTRY_CA_FILE": in + "/ca.pem",
		"FEEDS_DIRECT": "true", "MAVEN_DIRECT": "true", "MAVEN_URLS": "https://" + s.feeds() + "/maven", "FEED_OSV_ECOSYSTEMS": "npm,Alpine",
		"FEED_TRIVY_DB": s.upstream().inside + "/aquasec/trivy-db:2", "FEED_TRIVY_JAVA_DB": s.upstream().inside + "/aquasec/trivy-java-db:1", "FEED_TRIVY_CHECKS": s.upstream().inside + "/aquasec/trivy-checks:2",
		"FEED_OSV": "https://" + s.feeds() + "/osv", "FEED_NVD": "https://" + s.feeds() + "/nvd", "FEED_KEV": "https://" + s.feeds() + "/kev.json", "FEED_EPSS": "https://" + s.feeds() + "/epss.csv.gz",
		"ATTESTATION_FORMATS": "notation,cosign", "SSL_CERT_FILE": in + "/ca.pem"})
	s.start("builder", builder)

	// The generated password is in the log, once.
	var password string
	eventually(t, "the administrator's password", func() (bool, string) {
		m := regexp.MustCompile(`"username":"admin","password":"([A-Za-z0-9_-]{27})"`).FindStringSubmatch(apiLog())
		if m != nil {
			password = m[1]
		}
		return m != nil, tail(apiLog())
	})
	admin := w.login("admin", password)
	var me struct{ Evaluation bool }
	admin.want("GET", "/me", nil, &me)
	if !me.Evaluation {
		t.Error("the only account does not act alone")
	}
	type status struct {
		EvaluationMode, Signing, SigningKeyActive, Email, Webhooks, Ldap, Oidc, DependencyTrack bool
		BuilderStartedAt                                                                        *time.Time
	}
	var st status
	eventually(t, "the builder's switches", func() (bool, string) {
		admin.want("GET", "/system/status", nil, &st)
		return st.BuilderStartedAt != nil, fmt.Sprintf("%+v", st)
	})
	if !st.EvaluationMode || st.Signing || st.SigningKeyActive || st.Email || st.Webhooks || st.Ldap || st.Oidc || st.DependencyTrack {
		t.Errorf("%+v", st)
	}
	eventually(t, "databases", func() (bool, string) {
		var feeds []struct {
			Message        string
			Enabled, Stale bool
			Records        int
		}
		admin.want("GET", "/platform/vuln-feeds", nil, &feeds)
		ok := len(feeds) > 0
		for _, x := range feeds {
			ok = ok && (!x.Enabled || x.Message == "" && !x.Stale)
		}
		return ok, fmt.Sprintf("%+v", feeds)
	})

	// --- one account does everything: it owns the project
	ca, _ := os.ReadFile(filepath.Join(f.dir, "ca.pem"))
	id := admin.tested("/platform/registry-tests", M{"connection": M{"type": "oci", "url": s.upstream().inside, "auth": "anonymous", "direct": true, "allowPrivate": true, "ca": string(ca)}})
	var reg, project struct{ ID string }
	admin.want("POST", "/platform/registries", M{"testId": id, "alias": "up", "name": "Upstream", "rateLimitPerHour": 0, "maxParallelPulls": 2}, &reg)
	admin.want("POST", "/platform/projects", M{"slug": "team", "displayName": "Team", "owner": "admin"}, &project)
	admin.want("PUT", "/projects/"+project.ID+"/settings/registries/"+reg.ID, nil, nil)

	// --- admitted, unsigned, and its attestation says so
	rule := admin.rule(project.ID, reg.ID, "library/clean", "^1")
	if r := admin.run(project.ID, rule); r.Items[0].Status != "pushed" || r.Items[0].Digest != clean {
		t.Fatalf("%+v", r)
	}
	repo := "team/up/library/clean"
	if w.signed(repo, clean, "evaluation") == nil {
		t.Fatal("notation accepts an image that nobody signed")
	}
	if a, _, n := w.attestation(repo, clean); n != 1 || a.Predicate.Signed || !a.Predicate.Admitted {
		t.Errorf("%d attestations, the newest %+v", n, a.Predicate)
	}
	var images []struct{ ID, Repository string }
	admin.want("GET", "/projects/"+project.ID+"/images", nil, &images)
	var detail struct {
		Signatures []any
		Unsigned   []struct{ Digest string }
	}
	for _, i := range images {
		if i.Repository == "library/clean" {
			admin.want("GET", "/projects/"+project.ID+"/images/"+i.ID, nil, &detail)
		}
	}
	if len(detail.Signatures) != 0 || len(detail.Unsigned) != 1 || detail.Unsigned[0].Digest != clean {
		t.Errorf("%+v", detail)
	}
	if c, _ := admin.do("POST", "/platform/signing/backfill", nil, nil); c != 409 {
		t.Errorf("a backfill with signing off: %d", c)
	}

	// --- signing on: a key file and a restart, nothing else
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	must(t, err)
	f.write("evaluation.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}))
	leaf := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: subject("evaluation"), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
	der, err = x509.CreateCertificate(rand.Reader, leaf, w.ca, key.Public(), w.caKey)
	must(t, err)
	chain := string(certPEM(der)) + string(certPEM(w.ca.Raw))
	s.stop("builder")
	builder["OCISYNC_SIGNING_ENABLED"], builder["OCISYNC_SIGN_KEY_DIR"] = "true", in
	s.start("builder", builder)
	eventually(t, "signing on", func() (bool, string) {
		admin.want("GET", "/system/status", nil, &st)
		return st.Signing, fmt.Sprintf("%+v", st)
	})
	tid := admin.tested("/platform/signing-tests", M{"source": "file", "ref": "evaluation.key", "chain": chain})
	admin.want("POST", "/platform/signing-keys", M{"testId": tid, "name": "evaluation", "activate": true}, nil)
	admin.want("GET", "/system/status", nil, &st)
	if st.EvaluationMode || !st.SigningKeyActive {
		t.Errorf("%+v", st)
	}

	// --- the backfill signs what was admitted, without pulling it again
	type backfill struct {
		Status                          string
		Total, Signed, Attested, Failed int
	}
	var started backfill
	admin.want("POST", "/platform/signing/backfill", nil, &started)
	var over struct {
		Latest                               *backfill
		UnsignedImages, UnsignedAttestations int
	}
	eventually(t, "the backfill", func() (bool, string) {
		admin.want("GET", "/platform/signing/backfill", nil, &over)
		return over.Latest != nil && (over.Latest.Status == "done" || over.Latest.Status == "failed"), fmt.Sprintf("%+v", over.Latest)
	})
	if b := over.Latest; b.Status != "done" || b.Signed != 1 || b.Failed != 0 || over.UnsignedImages != 0 || over.UnsignedAttestations != 0 {
		t.Errorf("%+v %+v", over, *b)
	}
	must(t, w.signed(repo, clean, "evaluation"))
	a, m, n := w.attestation(repo, clean)
	if n != 2 || !a.Predicate.Signed || a.Predicate.Supersedes == nil {
		t.Errorf("%d attestations, the newest %+v", n, a.Predicate)
	}
	w.clis(repo, clean, m, "evaluation", chain, attest.PredicateType)
	var log struct{ Entries []struct{ Action string } }
	admin.want("GET", "/platform/audit?limit=200", nil, &log)
	got := []string{}
	for _, e := range log.Entries {
		got = append(got, e.Action)
	}
	for _, want := range []string{"admin.created", "builder.switches", "signing.backfill_requested", "signing.backfill_done"} {
		if !strings.Contains(strings.Join(got, " "), want) {
			t.Errorf("no %s in the audit log: %v", want, got)
		}
	}
}
