// SPDX-License-Identifier: Apache-2.0

//go:build e2e

// Package e2e runs the whole platform against real services.
//
//	make e2e          in containers, with the image that would be deployed
//	make e2e-local    as processes, where there is no container runtime
package e2e

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	tpurl "github.com/aquasecurity/trivy/pkg/purl"
	trivyoci "github.com/aquasecurity/trivy/pkg/vex/oci"
	xhttp "github.com/aquasecurity/trivy/pkg/x/http"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/notaryproject/notation-go"
	"github.com/notaryproject/notation-go/dir"
	nreg "github.com/notaryproject/notation-go/registry"
	"github.com/notaryproject/notation-go/verifier"
	"github.com/notaryproject/notation-go/verifier/trustpolicy"
	"github.com/notaryproject/notation-go/verifier/truststore"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	_ "modernc.org/sqlite" // writes the Java database
	"oras.land/oras-go/v2/content"
	oras "oras.land/oras-go/v2/registry/remote"
	"oras.land/oras-go/v2/registry/remote/auth"

	"ocisync/internal/attest"
	"ocisync/internal/vex"

	"ocisync/internal/scan/scantest"
)

// M is a JSON object.
type M = map[string]any

type world struct {
	stack
	t     *testing.T
	f     *files
	ca    *x509.Certificate // of the signing keys
	caKey *ecdsa.PrivateKey
	root  string // OpenBao's root token
	token string // the builder's
}

// person is someone with a browser.
type person struct {
	w *world
	c *http.Client
}

func (w *world) login(user, password string) *person {
	w.t.Helper()
	p := &person{w, w.f.client()}
	p.c.Jar, _ = cookiejar.New(nil)
	p.want("POST", "/auth/login", M{"username": user, "password": password}, nil)
	return p
}

func (p *person) do(method, path string, body, out any) (int, string) {
	p.w.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, p.w.api()+"/api/v1"+path, rd)
	must(p.w.t, err)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := p.c.Do(req)
	must(p.w.t, err)
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if out != nil && resp.StatusCode < 300 {
		must(p.w.t, json.Unmarshal(raw, out))
	}
	return resp.StatusCode, string(raw)
}

func (p *person) want(method, path string, body, out any) {
	p.w.t.Helper()
	if got, raw := p.do(method, path, body, out); got > 299 {
		p.w.t.Fatalf("%s %s: %d %s", method, path, got, raw)
	}
}

func (p *person) refused(what, method, path string, body any) {
	p.w.t.Helper()
	if got, raw := p.do(method, path, body, nil); got != 403 && got != 404 {
		p.w.t.Fatalf("%s: %d %s", what, got, raw)
	}
}

// tested starts a connection test and waits for its verdict.
func (p *person) tested(path string, body any) string {
	p.w.t.Helper()
	var t struct {
		ID, Status, Message string
		Steps               any
	}
	p.want("POST", path, body, &t)
	eventually(p.w.t, path, func() (bool, string) {
		p.want("GET", path+"/"+t.ID, nil, &t)
		return t.Status != "pending", t.Status
	})
	if t.Status != "passed" {
		p.w.t.Fatalf("%s: %+v", path, t)
	}
	return t.ID
}

func (w *world) registry(internal bool) []remote.Option {
	o := []remote.Option{remote.WithTransport(w.f.client().Transport)}
	if internal {
		o = append(o, remote.WithAuth(&authn.Basic{Username: "oci-sync", Password: registryPassword}))
	}
	return o
}

func (w *world) ref(internal bool, s string) name.Reference {
	host := w.upstream().outside
	if internal {
		host = w.internal().outside
	}
	r, err := name.ParseReference(host + "/" + s)
	must(w.t, err)
	return r
}

func (w *world) push(s string, img v1.Image) string {
	w.t.Helper()
	must(w.t, remote.Write(w.ref(false, s), img, w.registry(false)...))
	d, _ := img.Digest()
	return d.String()
}

// digest is what a tag of the internal registry points at, or nothing.
func (w *world) digest(s string) string {
	d, err := remote.Head(w.ref(true, s), w.registry(true)...)
	if err != nil {
		return ""
	}
	return d.Digest.String()
}

func (w *world) publishDB(repo, tag, mediaType string, dir string) {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	tw := tar.NewWriter(zw)
	list, err := os.ReadDir(dir)
	must(w.t, err)
	for _, e := range list {
		body, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		_ = tw.WriteHeader(&tar.Header{Name: e.Name(), Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(body)
	}
	_ = tw.Close()
	_ = zw.Close()
	w.publishBlob(repo, tag, mediaType, b.Bytes())
}

func (w *world) publishBlob(repo, tag, mediaType string, body []byte) {
	img, err := mutate.AppendLayers(mutate.MediaType(empty.Image, types.OCIManifestSchema1), static.NewLayer(body, types.MediaType(mediaType)))
	must(w.t, err)
	w.push(repo+":"+tag, img)
}

func (w *world) bao(method, path, token string, body any, out any) int {
	w.t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, "https://"+w.openbao().outside+"/v1/"+path, bytes.NewReader(raw))
	req.Header.Set("X-Vault-Token", token)
	resp, err := w.f.client().Do(req)
	must(w.t, err)
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if out != nil && resp.StatusCode < 300 && len(b) > 0 {
		must(w.t, json.Unmarshal(b, out))
	}
	return resp.StatusCode
}

func subject(cn string) pkix.Name {
	return pkix.Name{CommonName: cn, Organization: []string{"E2E"}, Country: []string{"CH"}, Province: []string{"ZH"}}
}

func certPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// key makes a key that never leaves OpenBao, and a certificate for it.
func (w *world) key(n string) (chain string) {
	w.t.Helper()
	var k struct {
		Data struct {
			Keys map[string]struct {
				PublicKey string `json:"public_key"`
			}
		}
	}
	w.bao("POST", "transit/keys/"+n, w.root, M{"type": "ecdsa-p256"}, nil)
	w.bao("GET", "transit/keys/"+n, w.root, nil, &k)
	blk, _ := pem.Decode([]byte(k.Data.Keys["1"].PublicKey))
	if blk == nil {
		w.t.Fatal("no public key")
	}
	pub, err := x509.ParsePKIXPublicKey(blk.Bytes)
	must(w.t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: subject(n), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, w.ca, pub, w.caKey)
	must(w.t, err)
	return string(certPEM(der)) + string(certPEM(w.ca.Raw))
}

// signed verifies as a cluster would: with notation, and not with our code.
func (w *world) signed(repo, digest, cn string) error {
	home := w.t.TempDir()
	d := filepath.Join(home, "truststore", "x509", "ca", "e2e")
	must(w.t, os.MkdirAll(d, 0o755))
	must(w.t, os.WriteFile(filepath.Join(d, "ca.pem"), certPEM(w.ca.Raw), 0o644))
	pol := &trustpolicy.Document{Version: "1.0", TrustPolicies: []trustpolicy.TrustPolicy{{Name: "e2e", RegistryScopes: []string{"*"}, SignatureVerification: trustpolicy.SignatureVerification{VerificationLevel: "strict"},
		TrustStores: []string{"ca:e2e"}, TrustedIdentities: []string{"x509.subject: C=CH,ST=ZH,O=E2E,CN=" + cn}}}}
	v, err := verifier.New(pol, truststore.NewX509TrustStore(dir.NewSysFS(home)), nil)
	must(w.t, err)
	_, _, err = notation.Verify(context.Background(), v, nreg.NewRepository(w.repo(repo)), notation.VerifyOptions{ArtifactReference: w.internal().outside + "/" + repo + "@" + digest, MaxSignatureAttempts: 10})
	return err
}

// repo reads the internal registry as a cluster does.
func (w *world) repo(repo string) *oras.Repository {
	host := w.internal().outside
	rep, err := oras.NewRepository(host + "/" + repo)
	must(w.t, err)
	rep.Client = &auth.Client{Client: w.f.client(), Credential: auth.StaticCredential(host, auth.Credential{Username: "oci-sync", Password: registryPassword})}
	return rep
}

// attestation finds the admission attestations of an image among its
// referrers, and returns the newest, the manifest it is in and how many there are.
func (w *world) attestation(repo, digest string) (attest.Statement, string, int) {
	w.t.Helper()
	ctx, rep := context.Background(), w.repo(repo)
	img, err := rep.Resolve(ctx, digest)
	must(w.t, err)
	var list []ocispec.Descriptor
	must(w.t, rep.Referrers(ctx, img, attest.ArtifactType, func(l []ocispec.Descriptor) error { list = append(list, l...); return nil }))
	var newest attest.Statement
	manifest := ""
	for _, d := range list {
		raw, err := content.FetchAll(ctx, rep, d)
		must(w.t, err)
		var m ocispec.Manifest
		must(w.t, json.Unmarshal(raw, &m))
		if len(m.Layers) != 1 {
			w.t.Fatalf("%s: %d layers", d.Digest, len(m.Layers))
		}
		raw, err = content.FetchAll(ctx, rep, m.Layers[0])
		must(w.t, err)
		st, err := attest.Unmarshal(raw)
		must(w.t, err)
		if manifest == "" || st.Predicate.Timestamp.After(newest.Predicate.Timestamp) {
			newest, manifest = st, d.Digest.String()
		}
	}
	if manifest == "" {
		w.t.Fatalf("%s@%s has no attestation", repo, digest)
	}
	return newest, manifest, len(list)
}

// sbom finds the CycloneDX SBOM of a platform image among its referrers,
// checks that it is one, and returns its digest.
func (w *world) sbom(repo, dg string) string {
	w.t.Helper()
	ctx, rep := context.Background(), w.repo(repo)
	img, err := rep.Resolve(ctx, dg)
	must(w.t, err)
	var list []ocispec.Descriptor
	must(w.t, rep.Referrers(ctx, img, "application/vnd.cyclonedx+json", func(l []ocispec.Descriptor) error { list = append(list, l...); return nil }))
	if len(list) != 1 {
		w.t.Fatalf("%s@%s has %d CycloneDX SBOMs", repo, dg, len(list))
	}
	raw, err := content.FetchAll(ctx, rep, list[0])
	must(w.t, err)
	var m ocispec.Manifest
	must(w.t, json.Unmarshal(raw, &m))
	raw, err = content.FetchAll(ctx, rep, m.Layers[0])
	must(w.t, err)
	var bom struct{ BOMFormat string }
	if err := json.Unmarshal(raw, &bom); err != nil || bom.BOMFormat != "CycloneDX" {
		w.t.Errorf("not a CycloneDX SBOM: %.100s", raw)
	}
	return list[0].Digest.String()
}

// vexReferrer finds the OpenVEX attestation of an image as Trivy's --vex oci
// does, and returns the referrer's manifest and the digest of the statement.
func (w *world) vexReferrer(repo, dg string) (string, string) {
	w.t.Helper()
	ctx, rep := context.Background(), w.repo(repo)
	img, err := rep.Resolve(ctx, dg)
	must(w.t, err)
	var list []ocispec.Descriptor
	must(w.t, rep.Referrers(ctx, img, attest.PayloadType, func(l []ocispec.Descriptor) error { list = append(list, l...); return nil }))
	if len(list) == 0 {
		w.t.Fatalf("%s@%s has no VEX attestation", repo, dg)
	}
	d := list[len(list)-1]
	if d.Annotations[attest.PredicateTypeAnnotation] != vex.PredicateType {
		w.t.Errorf("annotations %v", d.Annotations)
	}
	raw, err := content.FetchAll(ctx, rep, d)
	must(w.t, err)
	var m ocispec.Manifest
	must(w.t, json.Unmarshal(raw, &m))
	return d.Digest.String(), m.Layers[0].Digest.String()
}

// trivyVEX is what Trivy's --vex oci reads for an image.
func (w *world) trivyVEX(repo, dg string) []string {
	w.t.Helper()
	ca, err := os.ReadFile(filepath.Join(w.f.dir, "ca.pem"))
	must(w.t, err)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	ctx := xhttp.WithTransport(context.Background(), xhttp.NewTransport(xhttp.Options{CACerts: pool}))
	host := w.internal().outside
	name := repo[strings.LastIndex(repo, "/")+1:]
	p, err := tpurl.FromString("pkg:oci/" + name + "@" + dg + "?repository_url=" + host + "/" + repo)
	must(w.t, err)
	doc, err := trivyoci.Discover(ctx, p, ftypes.RegistryOptions{Credentials: []ftypes.Credential{{Username: "oci-sync", Password: registryPassword}}})
	must(w.t, err)
	if doc == nil {
		w.t.Fatalf("Trivy finds no VEX for %s@%s", repo, dg)
	}
	var out []string
	for _, st := range doc.Statements {
		out = append(out, string(st.Vulnerability.Name)+" "+string(st.Status))
	}
	return out
}

// clis verifies an attestation with the commands the documentation gives, when
// OCISYNC_TEST_NOTATION and OCISYNC_TEST_COSIGN name them.
func (w *world) clis(repo, digest, manifest, cn, chain, predicateType string) {
	w.t.Helper()
	notationBin, cosignBin := os.Getenv("OCISYNC_TEST_NOTATION"), os.Getenv("OCISYNC_TEST_COSIGN")
	if notationBin == "" && cosignBin == "" {
		return
	}
	home := w.t.TempDir()
	write := func(p string, b []byte) string {
		p = filepath.Join(home, p)
		must(w.t, os.MkdirAll(filepath.Dir(p), 0o700))
		must(w.t, os.WriteFile(p, b, 0o600))
		return p
	}
	host := w.internal().outside
	write(".docker/config.json", fmt.Appendf(nil, `{"auths":{%q:{"auth":%q}}}`, host, base64.StdEncoding.EncodeToString([]byte("oci-sync:"+registryPassword))))
	env := append(os.Environ(), "HOME="+home, "XDG_CONFIG_HOME="+filepath.Join(home, ".config"), "DOCKER_CONFIG="+filepath.Join(home, ".docker"),
		"SSL_CERT_FILE="+filepath.Join(w.f.dir, "ca.pem"))
	run := func(bin string, args ...string) string {
		cmd := exec.Command(bin, args...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err != nil {
			w.t.Errorf("%s %s: %v\n%s", filepath.Base(bin), strings.Join(args, " "), err, out)
		}
		return string(out)
	}
	if notationBin != "" {
		write(".config/notation/truststore/x509/ca/company/root.pem", certPEM(w.ca.Raw))
		write(".config/notation/trustpolicy.json", fmt.Appendf(nil, `{"version":"1.0","trustPolicies":[{"name":"admitted","registryScopes":["*"],
			"signatureVerification":{"level":"strict"},"trustStores":["ca:company"],"trustedIdentities":["x509.subject: C=CH,ST=ZH,O=E2E,CN=%s"]}]}`, cn))
		run(notationBin, "verify", "--username", "oci-sync", "--password", registryPassword, host+"/"+repo+"@"+manifest)
	}
	if cosignBin != "" {
		blk, _ := pem.Decode([]byte(chain))
		leaf, err := x509.ParseCertificate(blk.Bytes)
		must(w.t, err)
		der, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
		must(w.t, err)
		key := write("cosign.pub", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
		out := run(cosignBin, "verify-attestation", "--key", key, "--type", predicateType, "--insecure-ignore-tlog=true", host+"/"+repo+"@"+digest)
		if !strings.Contains(out, `"payloadType":"application/vnd.in-toto+json"`) {
			w.t.Errorf("cosign printed no attestation:\n%s", out)
		}
	}
}

type run struct {
	Run   struct{ ID, Status, Message, Trigger string }
	Items []struct {
		Tag, Digest, Status, Message string
		Blocking                     int
	}
}

func (p *person) rule(project, registry, repo, include string) string {
	p.w.t.Helper()
	var r struct{ ID string }
	p.want("POST", "/projects/"+project+"/rules", M{"registryId": registry, "repository": repo, "filter": M{"include": []string{include}}, "cron": "0 3 1 1 *", "enabled": true}, &r)
	if r.ID == "" {
		p.w.t.Fatal("the rule has no id")
	}
	return r.ID
}

// run runs a rule now, waits until it is finished, and returns its one image.
func (p *person) run(project, rule string) run {
	p.w.t.Helper()
	var ref struct{ RunID string }
	p.want("POST", "/projects/"+project+"/rules/"+rule+"/run", nil, &ref)
	var r run
	eventually(p.w.t, "run", func() (bool, string) {
		r = run{}
		p.want("GET", "/projects/"+project+"/rules/"+rule+"/runs/"+ref.RunID, nil, &r)
		return r.Run.Status == "done" || r.Run.Status == "failed", fmt.Sprintf("%+v", r)
	})
	if r.Run.Status != "done" || len(r.Items) != 1 {
		p.w.t.Fatalf("%+v", r)
	}
	return r
}

// env is an environment.
func env(m M) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		out[k] = fmt.Sprint(v)
	}
	return out
}

func TestEndToEnd(t *testing.T) {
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

	// --- upstream: the databases, and two images
	w.publishDB("aquasec/trivy-db", "2", "application/vnd.aquasec.trivy.db.layer.v1.tar+gzip",
		scantest.TrivyDB(t, time.Now().Add(-time.Hour), scantest.Adv("CVE-2026-1001", "alpine 3.18", "openssl", "3.1.4-r5", "HIGH")))
	w.publishDB("aquasec/trivy-java-db", "1", "application/vnd.aquasec.trivy.javadb.layer.v1.tar+gzip", scantest.JavaDB(t, time.Now().Add(-time.Hour), "g", "a", "1", "x")+"/java-db")
	w.publishBlob("aquasec/trivy-checks", "2", "application/vnd.cncf.openpolicyagent.layer.v1.tar+gzip", scantest.Checks(t, nil))
	openssl := func(version string) v1.Image {
		a := scantest.Alpine()
		a["lib/apk/db/installed"] = strings.ReplaceAll(a["lib/apk/db/installed"], "V:3.1.0-r0", "V:"+version)
		return scantest.Image(t, a)
	}
	clean := w.push("library/clean:1.0", openssl("3.1.4-r5"))
	bad := w.push("library/bad:1.0", openssl("3.1.0-r0"))

	// --- the key service: keys that stay there, and a token that can only sign
	var ini struct {
		RootToken string `json:"root_token"`
	}
	eventually(t, "OpenBao", func() (bool, string) {
		c := w.bao("POST", "sys/init", "", M{"recovery_shares": 1, "recovery_threshold": 1}, &ini)
		return c == 200, fmt.Sprint(c)
	})
	w.root = ini.RootToken
	eventually(t, "transit", func() (bool, string) {
		c := w.bao("POST", "sys/mounts/transit", w.root, M{"type": "transit"}, nil)
		return c == 204, fmt.Sprint(c)
	})
	w.bao("POST", "sys/policies/acl/builder", w.root, M{"policy": `path "transit/sign/*" { capabilities = ["update"] }`}, nil)
	var tok struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		}
	}
	w.bao("POST", "auth/token/create", w.root, M{"policies": []string{"builder"}}, &tok)
	w.token = tok.Auth.ClientToken
	f.write("bao.token", []byte(w.token+"\n"))

	// --- the platform
	pair := s.run(nil, "keygen")
	half := func(k string) string {
		m := regexp.MustCompile(k + `=(\S+)`).FindStringSubmatch(pair)
		if m == nil {
			t.Fatal("no " + k)
		}
		return m[1]
	}
	private, in := half("OCISYNC_HPKE_PRIVATE_KEY"), s.dir()
	owner := env(M{"DATABASE_URL": s.databaseURL(true)})
	s.run(owner, "migrate", "e2e_app")
	s.run(owner, "migrate", "e2e_app") // as every upgrade does
	s.breakglass("breakglass", adminPassword)
	apiLog := s.start("api", env(M{"DATABASE_URL": s.databaseURL(false), "REGISTRY_HOST": s.internal().inside, "HPKE_PUBLIC_KEY": half("OCISYNC_HPKE_PUBLIC_KEY"), "TLS_CERT": in + "/tls.pem", "TLS_KEY": in + "/tls.key",
		"LDAP_ENABLED": true, "LDAP_URL": s.ldapURL(), "LDAP_CA_FILE": in + "/ca.pem", "LDAP_BIND_DN": "cn=svc,ou=svc,dc=corp,dc=test", "LDAP_BIND_PASSWORD_FILE": in + "/ldap.pw", "LDAP_BASE_DN": "dc=corp,dc=test", "LDAP_USER_FILTER": "(&(objectClass=posixAccount)(uid=%s))"}))
	builderLog := s.start("builder", env(M{"DATABASE_URL": s.databaseURL(false), "REGISTRY_HOST": s.internal().inside, "HPKE_PRIVATE_KEY": private,
		"REGISTRY_USER": "oci-sync", "REGISTRY_PASSWORD_FILE": in + "/registry.pw", "REGISTRY_CA_FILE": in + "/ca.pem",
		"SIGNING_ENABLED": true, "SIGN_VAULT_ADDR": "https://" + s.openbao().inside, "SIGN_VAULT_TOKEN_PATH": in + "/bao.token", "SIGN_VAULT_CA_FILE": in + "/ca.pem",
		"FEEDS_DIRECT": "true", "MAVEN_DIRECT": "true", "MAVEN_URLS": "https://" + s.feeds() + "/maven", "FEED_OSV_ECOSYSTEMS": "npm,Alpine",
		"FEED_TRIVY_DB": s.upstream().inside + "/aquasec/trivy-db:2", "FEED_TRIVY_JAVA_DB": s.upstream().inside + "/aquasec/trivy-java-db:1", "FEED_TRIVY_CHECKS": s.upstream().inside + "/aquasec/trivy-checks:2",
		"FEED_OSV": "https://" + s.feeds() + "/osv", "FEED_NVD": "https://" + s.feeds() + "/nvd", "FEED_KEV": "https://" + s.feeds() + "/kev.json", "FEED_EPSS": "https://" + s.feeds() + "/epss.csv.gz",
		"ATTESTATION_FORMATS": "notation,cosign", "SSL_CERT_FILE": in + "/ca.pem"}))
	eventually(t, "API", func() (bool, string) {
		r, err := f.client().Get(s.api() + "/")
		if err != nil {
			return false, err.Error()
		}
		defer r.Body.Close()
		page, _ := io.ReadAll(r.Body)
		return r.StatusCode == 200 && bytes.Contains(page, []byte(`<div id="root"`)), r.Status
	})

	// --- an administrator sets it up
	nobody := &person{w, f.client()}
	if c, _ := nobody.do("GET", "/me", nil, nil); c != 401 {
		t.Errorf("without signing in: %d", c)
	}
	admin := w.login("breakglass", adminPassword)
	eventually(t, "databases", func() (bool, string) {
		var feeds []struct {
			Name, Message  string
			Enabled, Stale bool
			Records        int
		}
		admin.want("GET", "/platform/vuln-feeds", nil, &feeds)
		ok := len(feeds) == 7
		for _, x := range feeds {
			ok = ok && (!x.Enabled || x.Message == "" && !x.Stale && x.Records > 0)
		}
		return ok, fmt.Sprintf("%+v", feeds)
	})
	chains := map[string]string{}
	useKey := func(n string) {
		chains[n] = w.key(n)
		id := admin.tested("/platform/signing-tests", M{"source": "vault", "ref": "transit/" + n + "@1", "chain": chains[n]})
		admin.want("POST", "/platform/signing-keys", M{"testId": id, "name": n, "activate": true}, nil)
	}
	useKey("one")
	ca, _ := os.ReadFile(filepath.Join(f.dir, "ca.pem"))
	id := admin.tested("/platform/registry-tests", M{"connection": M{"type": "oci", "url": s.upstream().inside, "auth": "anonymous", "direct": true, "allowPrivate": true, "ca": string(ca)}})
	var reg, project struct{ ID string }
	admin.want("POST", "/platform/registries", M{"testId": id, "alias": "up", "name": "Upstream", "rateLimitPerHour": 0, "maxParallelPulls": 2}, &reg)

	// --- people sign in with the directory
	olivia, rene, mallory := w.login("olivia", "pw-olivia"), w.login("rene", "pw-rene"), w.login("mallory", "pw-mallory")
	if c, _ := nobody.do("POST", "/auth/login", M{"username": "olivia", "password": "wrong"}, nil); c != 401 {
		t.Errorf("a wrong password: %d", c)
	}
	admin.want("POST", "/platform/projects", M{"slug": "team", "displayName": "Team", "owner": "olivia"}, &project)
	P := "/projects/" + project.ID
	admin.want("PUT", "/platform/risk-managers/"+project.ID+"/rene", nil, nil)
	olivia.want("PUT", P+"/settings/registries/"+reg.ID, nil, nil)
	mallory.refused("a stranger sees the project", "GET", P, nil)

	// --- pull, scan, gate, sign, push
	cleanRule := olivia.rule(project.ID, reg.ID, "library/clean", "^1")
	if r := olivia.run(project.ID, cleanRule); r.Items[0].Status != "pushed" || r.Items[0].Digest != clean {
		t.Fatalf("clean: %+v", r)
	}
	if got := w.digest("team/up/library/clean:1.0"); got != clean {
		t.Fatalf("clean: the internal registry has %q", got)
	}
	must(t, w.signed("team/up/library/clean", clean, "one"))
	if w.signed("team/up/library/clean", clean, "two") == nil {
		t.Fatal("notation accepts a key that signed nothing, so this test proves nothing")
	}
	// It carries signed proof of why it was admitted.
	st, m, n := w.attestation("team/up/library/clean", clean)
	if p := st.Predicate; n != 1 || !p.Admitted || len(p.Gates) != 3 || len(p.Risks) != 0 || p.Source.Digest != clean || p.Source.Registry != "up" || p.Image.Tag != "1.0" ||
		len(p.Evidence) != 1 || len(p.Evidence[0].SBOMs) != 1 || p.Evidence[0].ScanReport == nil || p.Supersedes != nil || st.Subject[0].Digest["sha256"] != strings.TrimPrefix(clean, "sha256:") {
		t.Errorf("%d attestations, the newest: %+v", n, st)
	}
	// Its SBOM is CycloneDX, a referrer of the image, by the digest the attestation names.
	if ev := st.Predicate.Evidence; len(ev) == 1 && len(ev[0].SBOMs) == 1 {
		if got := w.sbom("team/up/library/clean", ev[0].Digest); ev[0].SBOMs[0].MediaType != "application/vnd.cyclonedx+json" || got != ev[0].SBOMs[0].Digest {
			t.Errorf("the attestation names %+v, the registry has %s", ev[0].SBOMs[0], got)
		}
	}
	must(t, w.signed("team/up/library/clean", m, "one"))
	w.clis("team/up/library/clean", clean, m, "one", chains["one"], attest.PredicateType)

	// --- an image that is blocked stays outside
	badRule := olivia.rule(project.ID, reg.ID, "library/bad", "^1")
	if r := olivia.run(project.ID, badRule); r.Items[0].Status != "blocked" || r.Items[0].Blocking != 1 {
		t.Fatalf("bad: %+v", r)
	}
	if got := w.digest("team/up/library/bad:1.0"); got != "" {
		t.Fatalf("a blocked image was pushed: %s", got)
	}

	// --- its owner asks for the risk to be accepted, and cannot decide that
	var inbox []M
	olivia.want("GET", P+"/risks/inbox", nil, &inbox)
	if len(inbox) != 1 || inbox[0]["vuln"] != "CVE-2026-1001" || inbox[0]["package"] != "openssl" || fmt.Sprintf("%.2f", inbox[0]["epss"]) != "0.42" {
		t.Fatalf("inbox: %v", inbox)
	}
	claim := M{"assessment": M{"exposure": "internal", "likelihood": 2, "impact": 2, "mitigations": "Not reachable from outside.", "treatment": "until_fix",
		"justification": "The service has no TLS listener.", "expiresOn": time.Now().AddDate(0, 0, 20).Format("2006-01-02")}}
	for _, k := range []string{"registryId", "repository", "vuln", "family", "package", "version"} {
		claim[k] = inbox[0][k]
	}
	var risk struct{ RiskID string }
	olivia.want("POST", P+"/risks", claim, &risk)
	decide, yes := P+"/risks/"+risk.RiskID+"/decision", M{"action": "validate", "comment": "Agreed."}
	olivia.refused("its owner decided", "POST", decide, yes)
	mallory.refused("a stranger decided", "POST", decide, yes)
	admin.refused("an administrator decided", "POST", decide, yes)
	if r := olivia.run(project.ID, badRule); r.Items[0].Status != "blocked" {
		t.Fatalf("asking is enough: %+v", r)
	}
	if got := w.digest("team/up/library/bad:1.0"); got != "" {
		t.Fatalf("asking is enough: %s", got)
	}

	// --- a risk manager accepts it, and the image goes through by itself
	rene.want("POST", decide, yes, nil)
	eventually(t, "push after the decision", func() (bool, string) {
		d := w.digest("team/up/library/bad:1.0")
		return d == bad, d
	})
	must(t, w.signed("team/up/library/bad", bad, "one")) // signed before it got its tag
	// Its attestation names the accepted risk, who asked and who agreed.
	st, m, _ = w.attestation("team/up/library/bad", bad)
	if p := st.Predicate; !p.Admitted || len(p.Risks) != 1 || p.Risks[0].ID.String() != risk.RiskID || p.Risks[0].CVE != "CVE-2026-1001" || p.Risks[0].Requester != "olivia" ||
		len(p.Risks[0].Approvers) != 1 || p.Risks[0].Approvers[0] != "rene" || p.Risks[0].Justification != "The service has no TLS listener." ||
		p.ValidUntil.After(time.Now().AddDate(0, 0, 22)) || p.Risks[0].Status != "affected" || len(p.Risks[0].Components) == 0 {
		t.Errorf("%+v", p)
	}
	must(t, w.signed("team/up/library/bad", m, "one"))
	// So does an OpenVEX attestation, signed the same way, for scanners.
	vm, vd := w.vexReferrer("team/up/library/bad", bad)
	if st.Predicate.VEX == nil || st.Predicate.VEX.Digest != vd || st.Predicate.VEX.MediaType != attest.PayloadType {
		t.Errorf("the attestation names %+v, the VEX is %s", st.Predicate.VEX, vd)
	}
	must(t, w.signed("team/up/library/bad", vm, "one"))
	w.clis("team/up/library/bad", bad, vm, "one", chains["one"], vex.PredicateType)
	if got := w.trivyVEX("team/up/library/bad", bad); len(got) != 1 || got[0] != "CVE-2026-1001 affected" {
		t.Errorf("Trivy reads %v", got)
	}
	// And the project's VEX says the same, in either format.
	var openvex struct {
		Statements []struct {
			Vulnerability struct{ Name string }
			Status        string
			Products      []struct {
				ID string `json:"@id"`
			}
		}
	}
	olivia.want("GET", P+"/vex", nil, &openvex)
	if s := openvex.Statements; len(s) != 1 || s[0].Vulnerability.Name != "CVE-2026-1001" || s[0].Status != "affected" || len(s[0].Products) != 1 ||
		!strings.HasSuffix(s[0].Products[0].ID, "/team/up/library/bad") {
		t.Errorf("%+v", openvex)
	}
	var bom struct{ BOMFormat, SpecVersion string }
	olivia.want("GET", P+"/vex?format=cyclonedx", nil, &bom)
	if bom.BOMFormat != "CycloneDX" || bom.SpecVersion != "1.6" {
		t.Errorf("%+v", bom)
	}
	w.clis("team/up/library/bad", bad, m, "one", chains["one"], attest.PredicateType)
	eventually(t, "run of the decision", func() (bool, string) {
		var runs []struct{ Trigger, Status string }
		olivia.want("GET", P+"/rules/"+badRule+"/runs", nil, &runs)
		for _, r := range runs {
			if r.Trigger == "risk" && r.Status == "done" {
				return true, ""
			}
		}
		return false, fmt.Sprintf("%+v", runs)
	})

	// --- it covers that version, and not whatever the tag points at next
	w.push("library/bad:1.0", openssl("3.0.9-r0"))
	if r := olivia.run(project.ID, badRule); r.Items[0].Status != "blocked" {
		t.Fatalf("another version: %+v", r)
	}
	if got := w.digest("team/up/library/bad:1.0"); got != bad {
		t.Fatalf("the tag moved to a blocked image: %s", got)
	}

	// --- a new key signs what is there already
	useKey("two")
	for repo, d := range map[string]string{"clean": clean, "bad": bad} {
		eventually(t, "re-signing "+repo, func() (bool, string) {
			err := w.signed("team/up/library/"+repo, d, "two")
			return err == nil, fmt.Sprint(err)
		})
		must(t, w.signed("team/up/library/"+repo, d, "one")) // until the old key is deleted
		// So are the attestations: anew, and the old ones stay.
		eventually(t, "attesting "+repo+" again", func() (bool, string) {
			st, m, n := w.attestation("team/up/library/"+repo, d)
			return n == 2 && st.Predicate.Supersedes != nil && st.Predicate.Supersedes.Reason == "the signing key was rotated" && w.signed("team/up/library/"+repo, m, "two") == nil,
				fmt.Sprintf("%d attestations, the newest: %+v", n, st.Predicate.Supersedes)
		})
		_, m, _ := w.attestation("team/up/library/"+repo, d)
		w.clis("team/up/library/"+repo, d, m, "two", chains["two"], attest.PredicateType)
	}

	// --- the risk manager changes their mind: a new attestation says so
	rene.want("POST", decide, M{"action": "reject", "comment": "A listener was found."}, nil)
	eventually(t, "the revocation to be attested", func() (bool, string) {
		st, m, n := w.attestation("team/up/library/bad", bad)
		p := st.Predicate
		return n == 3 && !p.Admitted && len(p.Risks) == 0 && p.Supersedes != nil && p.Supersedes.Reason == "an accepted risk it relied on expired or was revoked" &&
			w.signed("team/up/library/bad", m, "two") == nil, fmt.Sprintf("%d attestations, the newest: %+v", n, p)
	})
	if got := w.digest("team/up/library/bad:1.0"); got != bad {
		t.Errorf("the image was removed: %q", got)
	}

	// --- it can be watched, and it told nobody its secrets
	resp, err := http.Get(s.metrics() + "/metrics")
	must(t, err)
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	for _, want := range []string{"ocisync_signing_key_active 1", "ocisync_pushed_tags 2", `ocisync_feed_enabled{feed="trivy-db"} 1`, "ocisync_cache_quota_bytes "} {
		if !strings.Contains(string(page), want) {
			t.Errorf("no metric %s", want)
		}
	}
	code, audit := admin.do("GET", "/platform/audit.csv", nil, nil)
	if code != 200 || strings.Count(audit, "\n") < 15 || !strings.Contains(audit, "rene") {
		t.Errorf("audit: %d %s", code, audit)
	}
	logs := apiLog() + builderLog()
	for n, secret := range map[string]string{"registry password": registryPassword, "database password": dbPassword, "break-glass password": adminPassword, "LDAP password": "svc-secret",
		"password of a user": "pw-olivia", "HPKE key": private, "OpenBao token": w.token} {
		if strings.Contains(logs, secret) || strings.Contains(string(page), secret) || strings.Contains(audit, secret) {
			t.Errorf("the %s is in the logs, the metrics or the audit log", n)
		}
	}
	for i, line := range strings.Split(strings.TrimSpace(logs), "\n") {
		if !json.Valid([]byte(line)) {
			t.Errorf("line %d of the logs is not JSON: %s", i, line)
		}
	}
}
