// SPDX-License-Identifier: Apache-2.0

package attest

import (
	"time"

	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protodsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	"google.golang.org/protobuf/encoding/protojson"
)

// BundleType is a Sigstore bundle, as cosign v3 attaches attestations.
const BundleType = "application/vnd.dev.sigstore.bundle.v0.3+json"

// Bundle wraps a statement and its DSSE signature, made with a key and not a
// Sigstore certificate. There is no transparency log entry: the key is ours,
// so `cosign verify-attestation --key` needs `--insecure-ignore-tlog`.
func Bundle(statement, signature []byte, keyHint string) ([]byte, error) {
	return protojson.Marshal(&protobundle.Bundle{MediaType: BundleType,
		VerificationMaterial: &protobundle.VerificationMaterial{Content: &protobundle.VerificationMaterial_PublicKey{PublicKey: &protocommon.PublicKeyIdentifier{Hint: keyHint}}},
		Content: &protobundle.Bundle_DsseEnvelope{DsseEnvelope: &protodsse.Envelope{Payload: statement, PayloadType: PayloadType,
			Signatures: []*protodsse.Signature{{Sig: signature}}}}})
}

// BundleAnnotations are those cosign v3 puts on an attestation's manifest, by
// which it finds attestations of a predicate type.
func BundleAnnotations(issued time.Time, predicateType string) map[string]string {
	return map[string]string{
		"dev.sigstore.bundle.content":       "dsse-envelope",
		"dev.sigstore.bundle.predicateType": predicateType,
		PredicateTypeAnnotation:             predicateType,
		"org.opencontainers.image.created":  issued.UTC().Format(time.RFC3339),
	}
}

// PredicateTypeAnnotation says what an attestation referrer holds, so that a
// client can pick one without fetching the others. Trivy picks OpenVEX by it.
const PredicateTypeAnnotation = "in-toto.io/predicate-type"
