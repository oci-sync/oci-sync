// SPDX-License-Identifier: Apache-2.0

package target

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/notaryproject/notation-go"
	"github.com/olareg/olareg"
	"github.com/olareg/olareg/config"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"ocisync/internal/signing"
	"ocisync/internal/signing/signtest"
)

// fake is an in-memory registry, with or without the Referrers API, whose
// answers a test can change.
type fake struct {
	*httptest.Server
	mu   sync.Mutex
	hook func(http.ResponseWriter, *http.Request) bool
}

func start(t *testing.T, referrers bool) (*Registry, *fake) {
	t.Helper()
	o := olareg.New(config.Config{Storage: config.ConfigStorage{StoreType: config.StoreMem},
		API: config.ConfigAPI{Referrer: config.ConfigAPIReferrer{Enabled: &referrers}}})
	f := &fake{}
	f.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		h := f.hook
		f.mu.Unlock()
		if h != nil && h(w, r) {
			return
		}
		o.ServeHTTP(w, r)
	}))
	t.Cleanup(f.Close)
	return &Registry{Host: f.Listener.Addr().String(), Client: f.Client()}, f
}

func (f *fake) set(h func(http.ResponseWriter, *http.Request) bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hook = h
}

// fetch reads a manifest the way a client that is not regclient would.
func (f *fake) fetch(t *testing.T, path string) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest("GET", f.URL+"/v2/"+path, nil)
	req.Header.Set("Accept", ocispec.MediaTypeImageIndex+", "+ocispec.MediaTypeImageManifest)
	resp, err := f.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

// image pushes a small image by digest.
func image(t *testing.T, r *Repo, mediaType string) ocispec.Descriptor {
	t.Helper()
	ctx := context.Background()
	config, layer := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}`), []byte("layer "+time.Now().String())
	cd := ocispec.Descriptor{MediaType: ocispec.MediaTypeImageConfig, Digest: digest.FromBytes(config), Size: int64(len(config))}
	ld := ocispec.Descriptor{MediaType: ocispec.MediaTypeImageLayer, Digest: digest.FromBytes(layer), Size: int64(len(layer))}
	for _, b := range []struct {
		d   ocispec.Descriptor
		raw []byte
	}{{cd, config}, {ld, layer}} {
		if err := r.Blob(ctx, b.d, func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(string(b.raw))), nil }); err != nil {
			t.Fatal(err)
		}
	}
	if mediaType == "application/vnd.docker.distribution.manifest.v2+json" {
		cd.MediaType, ld.MediaType = "application/vnd.docker.container.image.v1+json", "application/vnd.docker.image.rootfs.diff.tar.gzip"
	}
	raw, _ := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": mediaType, "config": cd, "layers": []ocispec.Descriptor{ld}})
	d, err := r.Manifest(ctx, mediaType, raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Tag(ctx, d, raw, "1.0"); err != nil {
		t.Fatal(err)
	}
	return d
}

// key is an ECDSA key in a test key service, and its chain.
type key struct{ k *ecdsa.PrivateKey }

func (k key) SignDigest(_ context.Context, _ string, a signing.Algorithm, d []byte) ([]byte, error) {
	r, s, err := ecdsa.Sign(rand.Reader, k.k, d)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 2*a.FieldBytes)
	r.FillBytes(out[:a.FieldBytes])
	s.FillBytes(out[a.FieldBytes:])
	return out, nil
}

func signer(t *testing.T) (notation.Signer, []*x509.Certificate) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := signtest.NewCA(t, "ca")
	chain, err := signing.ParseChain(ca.Year(k.Public(), "signer"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	s, err := (&signing.Signers{Backends: map[string]signing.Backend{signing.Vault: key{k}}}).Signer(signing.Key{Source: signing.Vault, Ref: "transit/k@1", Chain: chain})
	if err != nil {
		t.Fatal(err)
	}
	return s, chain
}

func kinds(t *testing.T, r *Repo, subject ocispec.Descriptor) map[string]int {
	t.Helper()
	l, err := r.referrers(context.Background(), subject.Digest.String())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int{}
	for _, d := range l {
		out[d.ArtifactType]++
	}
	return out
}

func fallback(d ocispec.Descriptor) string { return strings.Replace(d.Digest.String(), ":", "-", 1) }

// The same calls work with and without the Referrers API. Without, the list
// is in the fallback tag, where other clients find it too.
func TestReferrers(t *testing.T) {
	ctx := context.Background()
	for _, api := range []bool{true, false} {
		t.Run(fmt.Sprint("api=", api), func(t *testing.T) {
			reg, f := start(t, api)
			r, err := reg.Repo(ctx, "team/app")
			if err != nil {
				t.Fatal(err)
			}
			img := image(t, r, ocispec.MediaTypeImageManifest)
			for range 2 { // the same document twice is one referrer
				if _, err := r.Attach(ctx, img, "application/spdx+json", []byte(`{"spdxVersion":"SPDX-2.3"}`), nil); err != nil {
					t.Fatal(err)
				}
			}
			s, chain := signer(t)
			sig, err := r.Sign(ctx, img, s, chain)
			if err != nil {
				t.Fatal(err)
			}
			if err := r.Verify(ctx, img.Digest.String(), sig, chain); err != nil {
				t.Error(err)
			}
			other, otherChain := signer(t)
			if err := r.Verify(ctx, img.Digest.String(), sig, otherChain); err == nil {
				t.Error("another CA verified the signature")
			}
			if _, err := r.Sign(ctx, img, other, otherChain); err != nil {
				t.Fatal(err)
			}
			if err := r.Verify(ctx, img.Digest.String(), sig, chain); err != nil {
				t.Errorf("a second signature hides the first: %v", err)
			}
			if k := kinds(t, r, img); k["application/spdx+json"] != 1 || k[typeNotation] != 2 || len(k) != 2 {
				t.Errorf("%v", k)
			}
			code, body := f.fetch(t, "team/app/manifests/"+fallback(img))
			switch {
			case api && code != 404:
				t.Errorf("a fallback tag next to the Referrers API: %d", code)
			case !api && code != 200:
				t.Fatalf("no fallback tag: %d", code)
			case !api:
				var idx ocispec.Index
				if err := json.Unmarshal(body, &idx); err != nil || len(idx.Manifests) != 3 {
					t.Errorf("%s %v", body, err)
				}
			}
			if d, err := r.Digest(ctx, "1.0"); d != img.Digest.String() || err != nil {
				t.Errorf("%s %v", d, err)
			}
			if d, err := r.Digest(ctx, "2.0"); d != "" || err != nil {
				t.Errorf("%s %v", d, err)
			}
		})
	}
}

// Another writer can drop an entry from the fallback tag. It is put again.
func TestFallbackLosesAnEntry(t *testing.T) {
	ctx := context.Background()
	reg, f := start(t, false)
	r, err := reg.Repo(ctx, "team/app")
	if err != nil {
		t.Fatal(err)
	}
	img := image(t, r, ocispec.MediaTypeImageManifest)
	lose := func(times int) {
		n := 0
		f.set(func(w http.ResponseWriter, req *http.Request) bool {
			if req.Method == http.MethodPut && strings.HasSuffix(req.URL.Path, "/manifests/"+fallback(img)) && n < times {
				n++
				io.Copy(io.Discard, req.Body)
				w.WriteHeader(http.StatusCreated) // as if overwritten at once
				return true
			}
			return false
		})
	}
	lose(1)
	if _, err := r.Attach(ctx, img, "application/spdx+json", []byte(`{}`), nil); err != nil {
		t.Fatal(err)
	}
	if k := kinds(t, r, img); k["application/spdx+json"] != 1 {
		t.Errorf("%v", k)
	}
	lose(tries + 1)
	if _, err := r.Attach(ctx, img, "application/vnd.cyclonedx+json", []byte(`{}`), nil); err == nil || !strings.Contains(err.Error(), "does not list") {
		t.Errorf("%v", err)
	}
	f.set(nil)
}

// Writers in this process take turns on a subject: none loses another's entry.
func TestFallbackWritersTakeTurns(t *testing.T) {
	ctx := context.Background()
	reg, _ := start(t, false)
	first, err := reg.Repo(ctx, "team/app")
	if err != nil {
		t.Fatal(err)
	}
	img := image(t, first, ocispec.MediaTypeImageManifest)
	var wg sync.WaitGroup
	errs := make([]error, 8)
	for i := range errs {
		wg.Go(func() {
			r, err := reg.Repo(ctx, "team/app") // each its own client, as each push has
			if err == nil {
				_, err = r.Attach(ctx, img, fmt.Sprintf("application/x.test.%d", i), []byte(`{}`), nil)
			}
			errs[i] = err
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	if k := kinds(t, first, img); len(k) != len(errs) {
		t.Errorf("%d of %d listed: %v", len(k), len(errs), k)
	}
}

// A registry that refuses Docker-format manifests says so clearly.
func TestDockerRefused(t *testing.T) {
	ctx := context.Background()
	reg, f := start(t, true)
	f.set(func(w http.ResponseWriter, req *http.Request) bool {
		if req.Method == http.MethodPut && strings.Contains(req.Header.Get("Content-Type"), "docker") {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return true
		}
		return false
	})
	r, err := reg.Repo(ctx, "team/app")
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json","config":{"mediaType":"application/vnd.docker.container.image.v1+json","digest":"sha256:` + fmt.Sprintf("%x", sha256.Sum256(nil)) + `","size":0},"layers":[]}`)
	if _, err := r.Manifest(ctx, "application/vnd.docker.distribution.manifest.v2+json", raw); !errors.Is(err, ErrDocker) {
		t.Errorf("%v", err)
	}
}

// Short-lived accounts are asked for each time a repository is opened, and
// no address is in what the registry's refusal says.
func TestLogin(t *testing.T) {
	ctx := context.Background()
	reg, f := start(t, true)
	f.set(func(w http.ResponseWriter, req *http.Request) bool {
		u, p, ok := req.BasicAuth()
		if !ok || u != "AWS" || p != "token" {
			w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
			w.WriteHeader(http.StatusUnauthorized)
			return true
		}
		return false
	})
	calls := 0
	reg.Login = func(context.Context) (string, string, error) { calls++; return "AWS", "token", nil }
	r, err := reg.Repo(ctx, "team/app")
	if err != nil {
		t.Fatal(err)
	}
	image(t, r, ocispec.MediaTypeImageManifest)
	if _, err := reg.Repo(ctx, "team/app"); err != nil || calls != 2 {
		t.Errorf("%d %v", calls, err)
	}
	reg.Login = func(context.Context) (string, string, error) { return "AWS", "expired", nil }
	r, _ = reg.Repo(ctx, "team/app")
	_, err = r.Digest(ctx, "1.0")
	if err == nil || !strings.Contains(err.Error(), "answered 401") || strings.Contains(err.Error(), reg.Host) {
		t.Errorf("%v", err)
	}
	reg.Login = func(context.Context) (string, string, error) { return "", "", errors.New("no AWS identity") }
	if _, err := reg.Repo(ctx, "team/app"); err == nil || !strings.Contains(err.Error(), "no AWS identity") {
		t.Errorf("%v", err)
	}
}
