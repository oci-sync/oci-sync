// SPDX-License-Identifier: Apache-2.0

// Package target writes to the internal registry, the only place images are
// stored. It never deletes anything there.
//
// The internal registry can be any implementation of the OCI Distribution
// spec: everything goes through regclient and the standard API. Where the
// registry has no Referrers API, what refers to an image (SBOMs, reports,
// signatures) is listed in the fallback tag of OCI 1.1, sha256-<hex>.
package target

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/notaryproject/notation-go"
	"github.com/notaryproject/notation-go/verifier"
	"github.com/notaryproject/notation-go/verifier/trustpolicy"
	"github.com/notaryproject/notation-go/verifier/truststore"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/regclient/regclient"
	rcconfig "github.com/regclient/regclient/config"
	"github.com/regclient/regclient/scheme/reg"
	"github.com/regclient/regclient/types/descriptor"
	"github.com/regclient/regclient/types/errs"
	"github.com/regclient/regclient/types/manifest"
	"github.com/regclient/regclient/types/ref"

	"ocisync/internal/attest"
)

// Registry is the internal registry.
type Registry struct {
	Host, User, Password string
	Client               *http.Client
	// Login, if set, gives the account instead of User and Password, each time
	// a repository is opened: ECR and Google issue tokens that expire.
	Login func(context.Context) (user, password string, err error)

	locks [64]sync.Mutex
}

// Repo is one repository in it.
type Repo struct {
	rc   *regclient.RegClient
	ref  ref.Ref
	reg  *Registry
	Name string // host/path
}

func (r *Registry) Repo(ctx context.Context, path string) (*Repo, error) {
	rf, err := ref.New(r.Host + "/" + path)
	if err != nil {
		return nil, err
	}
	user, pass := r.User, r.Password
	if r.Login != nil {
		if user, pass, err = r.Login(ctx); err != nil {
			return nil, fmt.Errorf("signing in to the internal registry: %w", err)
		}
	}
	// Docker's own configuration is ignored, so no other credential is used.
	// Nothing is cached: what was written is read back from the registry.
	h := rcconfig.HostNewName(r.Host)
	h.User, h.Pass = user, pass
	rc := regclient.New(regclient.WithConfigHost(*h), regclient.WithUserAgent("oci-sync"), regclient.WithRetryLimit(3),
		regclient.WithSlog(slog.New(slog.DiscardHandler)), regclient.WithRegOpts(reg.WithHTTPClient(r.Client)))
	return &Repo{rc: rc, ref: rf, reg: r, Name: r.Host + "/" + path}, nil
}

// lock serializes the writers of one subject's referrers in this process.
func (r *Registry) lock(key string) func() {
	h := fnv.New32a()
	h.Write([]byte(key))
	m := &r.locks[h.Sum32()%uint32(len(r.locks))]
	m.Lock()
	return m.Unlock
}

func (r *Repo) at(reference string) ref.Ref {
	if strings.Contains(reference, ":") {
		return r.ref.SetDigest(reference)
	}
	return r.ref.SetTag(reference)
}

// Digest is what a tag or digest resolves to; empty if it does not exist.
func (r *Repo) Digest(ctx context.Context, reference string) (string, error) {
	d, err := r.resolve(ctx, reference)
	if errors.Is(err, errs.ErrNotFound) {
		return "", nil
	}
	return d.Digest.String(), explain(err)
}

// Describe is what a digest names, as a subject is described: media type
// and size. It is not found, with no error, when the registry does not have it.
func (r *Repo) Describe(ctx context.Context, dig string) (ocispec.Descriptor, bool, error) {
	d, err := r.resolve(ctx, dig)
	if errors.Is(err, errs.ErrNotFound) {
		return d, false, nil
	}
	return d, err == nil, explain(err)
}

func (r *Repo) resolve(ctx context.Context, reference string) (ocispec.Descriptor, error) {
	m, err := r.rc.ManifestHead(ctx, r.at(reference), regclient.WithManifestRequireDigest())
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	d := m.GetDescriptor()
	return ocispec.Descriptor{MediaType: d.MediaType, Digest: d.Digest, Size: d.Size}, nil
}

// Open reads a blob to push.
type Open func() (io.ReadCloser, error)

// Blob uploads a blob, unless it is there already.
func (r *Repo) Blob(ctx context.Context, d ocispec.Descriptor, open Open) error {
	rd := descriptor.Descriptor{MediaType: d.MediaType, Digest: d.Digest, Size: d.Size}
	if b, err := r.rc.BlobHead(ctx, r.ref, rd); err == nil {
		return b.Close()
	} else if !errors.Is(err, errs.ErrNotFound) {
		return explain(err)
	}
	f, err := open()
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = r.rc.BlobPut(ctx, r.ref, rd, f)
	return explain(err)
}

// Manifest uploads a manifest by digest, byte for byte. One that refers to
// another is then listed among that one's referrers.
func (r *Repo) Manifest(ctx context.Context, mediaType string, raw []byte) (ocispec.Descriptor, error) {
	d := ocispec.Descriptor{MediaType: mediaType, Digest: digest.FromBytes(raw), Size: int64(len(raw))}
	m, err := manifest.New(manifest.WithRaw(raw), manifest.WithDesc(descriptor.Descriptor{MediaType: mediaType, Digest: d.Digest, Size: d.Size}))
	if err != nil {
		return d, fmt.Errorf("the manifest cannot be read: %w", err)
	}
	var subject *descriptor.Descriptor
	if s, ok := m.(manifest.Subjecter); ok {
		if subject, err = s.GetSubject(); err != nil {
			return d, err
		}
	}
	if subject != nil && subject.Digest != "" {
		return d, r.refer(ctx, subject.Digest.String(), m)
	}
	if have, err := r.Digest(ctx, d.Digest.String()); err != nil || have == d.Digest.String() {
		return d, err
	}
	return d, r.put(ctx, m)
}

func (r *Repo) put(ctx context.Context, m manifest.Manifest) error {
	d := m.GetDescriptor()
	err := r.rc.ManifestPut(ctx, r.ref.SetDigest(d.Digest.String()), m)
	if status(err) == http.StatusUnsupportedMediaType && strings.Contains(d.MediaType, "docker") {
		return ErrDocker
	}
	return explain(err)
}

// tries bounds how often a referrer is put again when it goes missing.
const tries = 3

// refer pushes a manifest that has a subject, and proves that the subject's
// referrers list it. With the Referrers API, the registry keeps that list.
// Without, regclient keeps it in the fallback tag: an index that every writer
// reads, changes and writes back, so that another writer can drop an entry in
// between. This process writes one subject at a time, and puts the manifest
// again, which adds it to the index again, until it is listed.
func (r *Repo) refer(ctx context.Context, subject string, m manifest.Manifest) error {
	defer r.reg.lock(r.Name + "@" + subject)()
	d := m.GetDescriptor().Digest
	for range tries {
		if ok, err := r.listed(ctx, subject, d); err != nil || ok {
			return err
		}
		if err := r.put(ctx, m); err != nil {
			return err
		}
	}
	if ok, err := r.listed(ctx, subject, d); err != nil || ok {
		return err
	}
	return fmt.Errorf("the internal registry does not list %s among the referrers of %s", d, subject)
}

func (r *Repo) listed(ctx context.Context, subject string, d digest.Digest) (bool, error) {
	l, err := r.referrers(ctx, subject)
	return slices.ContainsFunc(l, func(x descriptor.Descriptor) bool { return x.Digest == d }), err
}

// referrers lists what refers to a manifest: through the Referrers API, or
// the fallback tag where the registry has no such API.
func (r *Repo) referrers(ctx context.Context, subject string) ([]descriptor.Descriptor, error) {
	l, err := r.rc.ReferrerList(ctx, r.ref.SetDigest(subject))
	if err != nil {
		return nil, explain(err)
	}
	return l.Descriptors, nil
}

// ErrDocker means the registry is not set up to store Docker-format manifests.
// Converting one would change its digest, and with it every upstream signature.
var ErrDocker = errors.New("the internal registry refuses Docker-format manifests (with Zot, enable docker2s2 under http.compat)")

var httpStatus = regexp.MustCompile(`\[http ([0-9]{3})\]`)

// status is the HTTP status regclient reports in an error, or 0.
func status(err error) int {
	if err == nil {
		return 0
	}
	m := httpStatus.FindStringSubmatch(err.Error())
	if m == nil {
		return 0
	}
	var n int
	fmt.Sscan(m[1], &n)
	return n
}

// explain keeps the registry's answer, without addresses.
func explain(err error) error {
	if n := status(err); n != 0 {
		return fmt.Errorf("the internal registry answered %d", n)
	}
	switch {
	case errors.Is(err, errs.ErrNotFound):
		return errors.New("the internal registry answered 404")
	case errors.Is(err, errs.ErrHTTPUnauthorized):
		return errors.New("the internal registry answered 401")
	case errors.Is(err, errs.ErrHTTPRateLimit):
		return errors.New("the internal registry answered 429")
	case errors.Is(err, errs.ErrHTTPStatus):
		return errors.New("the internal registry answered with an error")
	case errors.Is(err, errs.ErrDigestMismatch):
		return errors.New("the internal registry stored something else than was sent")
	}
	return err
}

// Tag points a tag at a manifest, and checks that it does.
func (r *Repo) Tag(ctx context.Context, d ocispec.Descriptor, raw []byte, tag string) error {
	m, err := manifest.New(manifest.WithRaw(raw), manifest.WithDesc(descriptor.Descriptor{MediaType: d.MediaType, Digest: d.Digest, Size: d.Size}))
	if err != nil {
		return err
	}
	if err := r.rc.ManifestPut(ctx, r.ref.SetTag(tag), m); err != nil {
		return explain(err)
	}
	have, err := r.Digest(ctx, tag)
	if err == nil && have != d.Digest.String() {
		err = errors.New("the internal registry did not move the tag")
	}
	return err
}

var empty = []byte("{}")

// Attach stores a document as a referrer. The same document gives the same
// manifest, so attaching it again changes nothing.
func (r *Repo) Attach(ctx context.Context, subject ocispec.Descriptor, artifactType string, data []byte, annotations map[string]string) (ocispec.Descriptor, error) {
	config := ocispec.Descriptor{MediaType: ocispec.MediaTypeEmptyJSON, Digest: digest.FromBytes(empty), Size: int64(len(empty))}
	return r.attach(ctx, subject, artifactType, config, artifactType, data, annotations)
}

// attach pushes a manifest with one layer that refers to subject.
func (r *Repo) attach(ctx context.Context, subject ocispec.Descriptor, artifactType string, config ocispec.Descriptor, layerType string, data []byte, annotations map[string]string) (ocispec.Descriptor, error) {
	layer := ocispec.Descriptor{MediaType: layerType, Digest: digest.FromBytes(data), Size: int64(len(data))}
	for _, b := range []struct {
		d   ocispec.Descriptor
		raw []byte
	}{{config, empty}, {layer, data}} {
		if err := r.Blob(ctx, b.d, func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b.raw)), nil }); err != nil {
			return ocispec.Descriptor{}, err
		}
	}
	m := ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest, ArtifactType: artifactType, Config: config, Layers: []ocispec.Descriptor{layer},
		Subject: &ocispec.Descriptor{MediaType: subject.MediaType, Digest: subject.Digest, Size: subject.Size}, Annotations: maps.Clone(annotations)}
	m.SchemaVersion = 2
	raw, err := json.Marshal(m)
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	return r.Manifest(ctx, m.MediaType, raw)
}

const (
	typeNotation = "application/vnd.cncf.notary.signature"
	envelope     = "application/jose+json"
)

// Attestation is a statement about an image, signed in one format or both.
type Attestation struct {
	Statement []byte
	// ArtifactType of the referrer that holds the statement, and the
	// statement's predicate type. Empty: an admission attestation.
	ArtifactType, PredicateType string
	Issued                      time.Time
	// Notation, if set, signs the referrer that holds the statement. The
	// signature expires after Expiry.
	Notation notation.Signer
	Chain    []*x509.Certificate
	Expiry   time.Duration
	// Bundle, if set, is a cosign bundle of the statement, attached as cosign
	// v3 attaches one.
	Bundle []byte
	// Unsigned attaches the referrer that holds the statement and nothing
	// else: signing is off (US-C2). Neither Notation nor Bundle may be set.
	Unsigned bool
}

// Attested is what Attest wrote: digests of the manifests.
type Attested struct{ Statement, Signature, Bundle string }

// Attest attaches an attestation to an image that is already in the registry,
// and signs it. Each manifest is read back from the referrers list.
func (r *Repo) Attest(ctx context.Context, subject ocispec.Descriptor, a Attestation) (Attested, error) {
	var out Attested
	if a.ArtifactType == "" {
		a.ArtifactType, a.PredicateType = attest.ArtifactType, attest.PredicateType
	}
	created := map[string]string{ocispec.AnnotationCreated: a.Issued.UTC().Format(time.RFC3339), attest.PredicateTypeAnnotation: a.PredicateType}
	if a.Unsigned != (a.Notation == nil && a.Bundle == nil) {
		return out, errors.New("an attestation is signed in a format, or explicitly unsigned")
	}
	if a.Unsigned || a.Notation != nil {
		config := ocispec.Descriptor{MediaType: ocispec.MediaTypeEmptyJSON, Digest: digest.FromBytes(empty), Size: int64(len(empty))}
		d, err := r.attach(ctx, subject, a.ArtifactType, config, attest.PayloadType, a.Statement, created)
		if err != nil {
			return out, err
		}
		out.Statement = d.Digest.String()
		if a.Unsigned {
			return out, nil
		}
		if out.Signature, err = r.SignUntil(ctx, d, a.Notation, a.Chain, a.Expiry); err != nil {
			return out, err
		}
	}
	if a.Bundle != nil {
		d, err := r.Attach(ctx, subject, attest.BundleType, a.Bundle, attest.BundleAnnotations(a.Issued, a.PredicateType))
		if err != nil {
			return out, err
		}
		out.Bundle = d.Digest.String()
	}
	return out, nil
}

// Sign adds a Notation signature to a manifest that is already in the registry,
// then reads it back and verifies it as a cluster would. It returns the digest
// of the signature's manifest.
func (r *Repo) Sign(ctx context.Context, subject ocispec.Descriptor, s notation.Signer, chain []*x509.Certificate) (string, error) {
	return r.SignUntil(ctx, subject, s, chain, 0)
}

// SignUntil is Sign for a signature that expires after a while: Notation
// refuses it then, at the strict verification level clusters use.
func (r *Repo) SignUntil(ctx context.Context, subject ocispec.Descriptor, s notation.Signer, chain []*x509.Certificate, expiry time.Duration) (string, error) {
	repo := &notary{r: r}
	ref := r.Name + "@" + subject.Digest.String()
	opts := notation.SignerSignOptions{SignatureMediaType: envelope, SigningAgent: "oci-sync", ExpiryDuration: expiry}
	if _, err := notation.Sign(ctx, s, repo, notation.SignOptions{SignerSignOptions: opts, ArtifactReference: ref}); err != nil {
		return "", explain(err)
	}
	if err := r.Verify(ctx, subject.Digest.String(), repo.pushed, chain); err != nil {
		return "", fmt.Errorf("the signature cannot be verified in the internal registry: %w", err)
	}
	return repo.pushed, nil
}

// Verify proves that one signature is listed among the image's referrers, and
// satisfies a trust policy with the chain's root and this exact signer.
func (r *Repo) Verify(ctx context.Context, dig, sig string, chain []*x509.Certificate) error {
	return r.verify(ctx, dig, sig, chain, nil)
}

// VerifyOld is Verify for a certificate that may have expired since it signed.
func (r *Repo) VerifyOld(ctx context.Context, dig, sig string, chain []*x509.Certificate) error {
	return r.verify(ctx, dig, sig, chain, map[trustpolicy.ValidationType]trustpolicy.ValidationAction{
		trustpolicy.TypeAuthenticTimestamp: trustpolicy.ActionLog, trustpolicy.TypeExpiry: trustpolicy.ActionLog})
}

func (r *Repo) verify(ctx context.Context, dig, sig string, chain []*x509.Certificate, relax map[trustpolicy.ValidationType]trustpolicy.ValidationAction) error {
	over := map[trustpolicy.ValidationType]trustpolicy.ValidationAction{trustpolicy.TypeRevocation: trustpolicy.ActionSkip}
	maps.Copy(over, relax)
	v, err := verifier.New(&trustpolicy.Document{Version: "1.0", TrustPolicies: []trustpolicy.TrustPolicy{{Name: "internal", RegistryScopes: []string{"*"},
		TrustStores: []string{"ca:internal"}, TrustedIdentities: []string{"*"}, SignatureVerification: trustpolicy.SignatureVerification{VerificationLevel: "strict",
			Override: over}}}}, roots{chain[len(chain)-1]}, nil)
	if err != nil {
		return err
	}
	_, out, err := notation.Verify(ctx, v, &notary{r: r, only: sig}, notation.VerifyOptions{ArtifactReference: r.Name + "@" + dig, MaxSignatureAttempts: 10})
	if err != nil {
		return err
	}
	if len(out) != 1 || !out[0].EnvelopeContent.SignerInfo.CertificateChain[0].Equal(chain[0]) {
		return errors.New("another certificate signed it")
	}
	return nil
}

// Limits of what a signature may be, as the notation CLI has them.
const (
	maxSignatureManifest = 4 << 20
	maxSignature         = 32 << 20
)

// notary lets Notation read and write signatures through regclient. It stores
// them in the layout Notation's own client does.
type notary struct {
	r      *Repo
	only   string // when reading, only this signature manifest
	pushed string // the signature manifest written
}

func (n *notary) Resolve(ctx context.Context, reference string) (ocispec.Descriptor, error) {
	return n.r.resolve(ctx, reference)
}

func (n *notary) ListSignatures(ctx context.Context, d ocispec.Descriptor, fn func([]ocispec.Descriptor) error) error {
	l, err := n.r.referrers(ctx, d.Digest.String())
	if err != nil {
		return err
	}
	var out []ocispec.Descriptor
	for _, x := range l {
		if x.ArtifactType == typeNotation && (n.only == "" || x.Digest.String() == n.only) {
			out = append(out, ocispec.Descriptor{MediaType: x.MediaType, Digest: x.Digest, Size: x.Size, ArtifactType: x.ArtifactType, Annotations: x.Annotations})
		}
	}
	return fn(out)
}

func (n *notary) FetchSignatureBlob(ctx context.Context, d ocispec.Descriptor) ([]byte, ocispec.Descriptor, error) {
	if d.MediaType != ocispec.MediaTypeImageManifest || d.Size > maxSignatureManifest {
		return nil, ocispec.Descriptor{}, errors.New("not a signature manifest")
	}
	m, err := n.r.rc.ManifestGet(ctx, n.r.ref.SetDigest(d.Digest.String()))
	if err != nil {
		return nil, ocispec.Descriptor{}, explain(err)
	}
	if m.GetDescriptor().Digest != d.Digest {
		return nil, ocispec.Descriptor{}, errors.New("the internal registry sent another manifest")
	}
	var sm ocispec.Manifest
	raw, err := m.RawBody()
	if err == nil {
		err = json.Unmarshal(raw, &sm)
	}
	if err != nil || len(sm.Layers) != 1 || sm.Layers[0].Size > maxSignature {
		return nil, ocispec.Descriptor{}, errors.New("a signature manifest needs exactly one envelope, of at most 32 MiB")
	}
	l := sm.Layers[0]
	b, err := n.r.rc.BlobGet(ctx, n.r.ref, descriptor.Descriptor{MediaType: l.MediaType, Digest: l.Digest, Size: l.Size})
	if err != nil {
		return nil, ocispec.Descriptor{}, explain(err)
	}
	defer b.Close()
	data, err := io.ReadAll(io.LimitReader(b, l.Size+1))
	if err != nil {
		return nil, ocispec.Descriptor{}, err
	}
	if int64(len(data)) != l.Size || digest.FromBytes(data) != l.Digest {
		return nil, ocispec.Descriptor{}, errors.New("the internal registry sent another signature")
	}
	return data, l, nil
}

// PushSignature writes what Notation's own client writes: the envelope as the
// one layer, and an empty config whose media type says it is a signature.
func (n *notary) PushSignature(ctx context.Context, mediaType string, blob []byte, subject ocispec.Descriptor, annotations map[string]string) (ocispec.Descriptor, ocispec.Descriptor, error) {
	config := ocispec.Descriptor{MediaType: typeNotation, Digest: digest.FromBytes(empty), Size: int64(len(empty))}
	ann := maps.Clone(annotations)
	if ann == nil {
		ann = map[string]string{}
	}
	if _, ok := ann[ocispec.AnnotationCreated]; !ok {
		ann[ocispec.AnnotationCreated] = time.Now().UTC().Format(time.RFC3339)
	}
	d, err := n.r.attach(ctx, subject, "", config, mediaType, blob, ann)
	if err != nil {
		return ocispec.Descriptor{}, ocispec.Descriptor{}, err
	}
	n.pushed = d.Digest.String()
	return ocispec.Descriptor{MediaType: mediaType, Digest: digest.FromBytes(blob), Size: int64(len(blob))}, d, nil
}

type roots []*x509.Certificate

func (s roots) GetCertificates(_ context.Context, t truststore.Type, name string) ([]*x509.Certificate, error) {
	if t != truststore.TypeCA || name != "internal" {
		return nil, errors.New("no such trust store")
	}
	return s, nil
}
