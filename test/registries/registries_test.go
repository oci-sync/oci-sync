// SPDX-License-Identifier: Apache-2.0

//go:build registries

// Package registries pushes to real registries, as the builder does, and reads
// what it pushed back with other clients, as clusters do. One registry has the
// Referrers API, the other only the fallback tag of OCI 1.1.
package registries

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/notaryproject/notation-go"
	nregistry "github.com/notaryproject/notation-go/registry"
	"github.com/notaryproject/notation-go/verifier"
	"github.com/notaryproject/notation-go/verifier/trustpolicy"
	"github.com/notaryproject/notation-go/verifier/truststore"
	"github.com/opencontainers/go-digest"
	specs "github.com/opencontainers/image-spec/specs-go"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"golang.org/x/crypto/bcrypt"
	"oras.land/oras-go/v2/registry/remote"
	"oras.land/oras-go/v2/registry/remote/auth"

	"ocisync/internal/signing"
	"ocisync/internal/signing/signtest"
	"ocisync/internal/target"
)

const user, password = "oci-sync", "e2e-password"

// registry is one running registry, and what the test expects of it.
type registry struct {
	name, host string
	api        bool // has the Referrers API
}

// up starts the registries of compose.yaml with a fresh certificate and
// account, and stops them when the test ends.
func up(t *testing.T) ([]registry, *http.Client) {
	t.Helper()
	state := t.TempDir()
	if err := os.Chmod(state, 0o755); err != nil { // the containers run as other users
		t.Fatal(err)
	}
	write := func(name string, b []byte) {
		if err := os.WriteFile(filepath.Join(state, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "registries"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, DNSNames: []string{"localhost"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	write("tls.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	write("tls.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	hash, _ := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	write("htpasswd", fmt.Appendf(nil, "%s:%s\n", user, hash))
	zot, _ := json.Marshal(map[string]any{
		"storage": map[string]any{"rootDirectory": "/var/lib/registry"},
		"log":     map[string]any{"level": "error"},
		"http": map[string]any{"address": "0.0.0.0", "port": "5000", "compat": []string{"docker2s2"},
			"tls":  map[string]string{"cert": "/state/tls.pem", "key": "/state/tls.key"},
			"auth": map[string]any{"htpasswd": map[string]string{"path": "/state/htpasswd"}}},
	})
	write("zot.json", zot)

	compose := func(args ...string) string {
		cmd := exec.Command("docker", append([]string{"compose", "-f", "compose.yaml"}, args...)...)
		cmd.Env = append(os.Environ(), "STATE="+state)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("docker compose %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return strings.TrimSpace(string(out))
	}
	compose("up", "-d", "--wait")
	t.Cleanup(func() {
		if t.Failed() {
			t.Log(compose("logs"))
		}
		compose("down", "-v")
	})

	pool := x509.NewCertPool()
	c, _ := x509.ParseCertificate(der)
	pool.AddCert(c)
	hc := &http.Client{Timeout: time.Minute, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	var out []registry
	for _, r := range []registry{{name: "zot", api: true}, {name: "distribution", api: false}} {
		r.host = compose("port", r.name, "5000")
		for i := 0; ; i++ { // until it answers: 401 without an account
			resp, err := hc.Get("https://" + r.host + "/v2/")
			if err == nil {
				resp.Body.Close()
				if resp.StatusCode == http.StatusUnauthorized {
					break
				}
			}
			if i == 120 {
				t.Fatalf("%s does not answer: %v", r.name, err)
			}
			time.Sleep(500 * time.Millisecond)
		}
		out = append(out, r)
	}
	return out, hc
}

// testKey is a key service with one ECDSA key.
type testKey struct{ k *ecdsa.PrivateKey }

func (k testKey) SignDigest(_ context.Context, _ string, a signing.Algorithm, d []byte) ([]byte, error) {
	r, s, err := ecdsa.Sign(rand.Reader, k.k, d)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 2*a.FieldBytes)
	r.FillBytes(out[:a.FieldBytes])
	s.FillBytes(out[a.FieldBytes:])
	return out, nil
}

type roots []*x509.Certificate

func (r roots) GetCertificates(context.Context, truststore.Type, string) ([]*x509.Certificate, error) {
	return r, nil
}

func TestRegistries(t *testing.T) {
	regs, hc := up(t)
	ctx := context.Background()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := signtest.NewCA(t, "registries")
	chain, err := signing.ParseChain(ca.Year(k.Public(), "builder"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	signer, err := (&signing.Signers{Backends: map[string]signing.Backend{signing.Vault: testKey{k}}}).Signer(signing.Key{Source: signing.Vault, Ref: "transit/k@1", Chain: chain})
	if err != nil {
		t.Fatal(err)
	}

	for _, rg := range regs {
		t.Run(rg.name, func(t *testing.T) {
			reg := &target.Registry{Host: rg.host, User: user, Password: password, Client: hc}
			repo, err := reg.Repo(ctx, "team/app")
			if err != nil {
				t.Fatal(err)
			}
			// An index of an OCI and a Docker-format image, pushed as the
			// builder does: blobs, manifests by digest, referrers, the tag last.
			amd, amdRaw := image(t, repo, ocispec.MediaTypeImageManifest, "amd64")
			arm, _ := image(t, repo, "application/vnd.docker.distribution.manifest.v2+json", "arm64")
			idxRaw, _ := json.Marshal(ocispec.Index{Versioned: specs.Versioned{SchemaVersion: 2}, MediaType: ocispec.MediaTypeImageIndex, Manifests: []ocispec.Descriptor{
				withPlatform(amd, "amd64"), withPlatform(arm, "arm64")}})
			idx, err := repo.Manifest(ctx, ocispec.MediaTypeImageIndex, idxRaw)
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range []ocispec.Descriptor{amd, arm} {
				if _, err := repo.Attach(ctx, d, "application/spdx+json", []byte(`{"spdxVersion":"SPDX-2.3","name":"`+d.Digest.String()+`"}`), nil); err != nil {
					t.Fatal(err)
				}
			}
			sig, err := repo.Sign(ctx, idx, signer, chain)
			if err != nil {
				t.Fatal(err)
			}
			if err := repo.Tag(ctx, idx, idxRaw, "1.0"); err != nil {
				t.Fatal(err)
			}
			if err := repo.Tag(ctx, amd, amdRaw, "1.0-amd64"); err != nil {
				t.Fatal(err)
			}

			// Where the registry lists referrers: its API, or the fallback tag.
			api := status(t, hc, rg.host, "team/app/referrers/"+idx.Digest.String())
			fallback := status(t, hc, rg.host, "team/app/manifests/"+strings.Replace(idx.Digest.String(), ":", "-", 1))
			if rg.api && (api != 200 || fallback != 404) || !rg.api && (api == 200 || fallback != 200) {
				t.Errorf("Referrers API %d, fallback tag %d; want the %s", api, fallback, map[bool]string{true: "API", false: "fallback tag"}[rg.api])
			}

			// Another client finds what was attached, as a cluster's would.
			other, err := remote.NewRepository(rg.host + "/team/app")
			if err != nil {
				t.Fatal(err)
			}
			other.Client = &auth.Client{Client: hc, Credential: auth.StaticCredential(rg.host, auth.Credential{Username: user, Password: password})}
			kinds := map[string]int{}
			if err := other.Referrers(ctx, amd, "", func(l []ocispec.Descriptor) error {
				for _, d := range l {
					kinds[d.ArtifactType]++
				}
				return nil
			}); err != nil || kinds["application/spdx+json"] != 1 {
				t.Errorf("referrers of the amd64 image: %v %v", kinds, err)
			}
			v, err := verifier.New(&trustpolicy.Document{Version: "1.0", TrustPolicies: []trustpolicy.TrustPolicy{{Name: "t", RegistryScopes: []string{"*"},
				TrustStores: []string{"ca:t"}, TrustedIdentities: []string{"x509.subject: C=CH, ST=ZH, O=Test, CN=builder"},
				SignatureVerification: trustpolicy.SignatureVerification{VerificationLevel: "strict"}}}}, roots{ca.Cert}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := notation.Verify(ctx, v, nregistry.NewRepository(other), notation.VerifyOptions{ArtifactReference: rg.host + "/team/app@" + idx.Digest.String(), MaxSignatureAttempts: 10}); err != nil {
				t.Errorf("notation: %v", err)
			}
			if err := repo.Verify(ctx, idx.Digest.String(), sig, chain); err != nil {
				t.Error(err)
			}
			if d, err := other.Resolve(ctx, "1.0"); err != nil || d.Digest != idx.Digest {
				t.Errorf("1.0 is %v: %v", d.Digest, err)
			}

			// Builders' pushes of one image take turns, so none is lost.
			var wg sync.WaitGroup
			errs := make([]error, 6)
			for i := range errs {
				wg.Go(func() {
					r, err := reg.Repo(ctx, "team/app")
					if err == nil {
						_, err = r.Attach(ctx, idx, fmt.Sprintf("application/x.oci-sync.test.%d", i), []byte(`{}`), nil)
					}
					errs[i] = err
				})
			}
			wg.Wait()
			n := 0
			_ = other.Referrers(ctx, idx, "", func(l []ocispec.Descriptor) error { n += len(l); return nil })
			for _, err := range errs {
				if err != nil {
					t.Error(err)
				}
			}
			if n != len(errs)+1 { // and the signature
				t.Errorf("%d referrers of the index, want %d", n, len(errs)+1)
			}
		})
	}
}

func withPlatform(d ocispec.Descriptor, arch string) ocispec.Descriptor {
	d.Platform = &ocispec.Platform{OS: "linux", Architecture: arch}
	return d
}

// image pushes a small image by digest.
func image(t *testing.T, r *target.Repo, mediaType, arch string) (ocispec.Descriptor, []byte) {
	t.Helper()
	ctx := context.Background()
	config := fmt.Appendf(nil, `{"architecture":%q,"os":"linux","rootfs":{"type":"layers","diff_ids":[]}}`, arch)
	layer := fmt.Appendf(nil, "layer %s %s", arch, time.Now())
	cd := ocispec.Descriptor{MediaType: ocispec.MediaTypeImageConfig, Digest: digest.FromBytes(config), Size: int64(len(config))}
	ld := ocispec.Descriptor{MediaType: ocispec.MediaTypeImageLayer, Digest: digest.FromBytes(layer), Size: int64(len(layer))}
	for _, b := range [][]byte{config, layer} {
		if err := r.Blob(ctx, ocispec.Descriptor{Digest: digest.FromBytes(b), Size: int64(len(b))}, func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil }); err != nil {
			t.Fatal(err)
		}
	}
	if strings.Contains(mediaType, "docker") {
		cd.MediaType, ld.MediaType = "application/vnd.docker.container.image.v1+json", "application/vnd.docker.image.rootfs.diff.tar.gzip"
	}
	raw, _ := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": mediaType, "config": cd, "layers": []ocispec.Descriptor{ld}})
	d, err := r.Manifest(ctx, mediaType, raw)
	if err != nil {
		t.Fatal(err)
	}
	return d, raw
}

// status asks the registry directly, signed in.
func status(t *testing.T, hc *http.Client, host, path string) int {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, "https://"+host+"/v2/"+path, nil)
	req.SetBasicAuth(user, password)
	req.Header.Set("Accept", ocispec.MediaTypeImageIndex+", "+ocispec.MediaTypeImageManifest)
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}
