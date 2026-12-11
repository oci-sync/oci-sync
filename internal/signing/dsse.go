// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
)

// ErrCosignKey means the key cannot make signatures that cosign verifies.
// cosign verifies ECDSA keys with SHA-256, and RSA keys with PKCS #1 v1.5,
// which our key services are never asked for.
var ErrCosignKey = errors.New("cosign signatures need an ECDSA P-256 key")

// PAE is DSSE's pre-authentication encoding: what a DSSE signature covers.
func PAE(payloadType string, payload []byte) []byte {
	return fmt.Appendf(nil, "DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(payload), payload)
}

// SignDSSE signs a DSSE envelope's payload for cosign, and returns the
// signature in ASN.1, as DSSE and cosign expect it. The key never leaves its
// key service, and the signature is checked against the certificate.
func (s *Signers) SignDSSE(ctx context.Context, k Key, payloadType string, payload []byte) ([]byte, error) {
	if err := CosignKey(k.Chain); err != nil {
		return nil, err
	}
	sig, _, err := s.raw(ctx, k, PAE(payloadType, payload))
	if err != nil {
		return nil, err
	}
	var v struct{ R, S *big.Int }
	v.R, v.S = new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	return asn1.Marshal(v)
}

// CosignKey checks that a chain's key can sign for cosign.
func CosignKey(chain []*x509.Certificate) error {
	if len(chain) == 0 {
		return ErrCosignKey
	}
	if k, ok := chain[0].PublicKey.(*ecdsa.PublicKey); !ok || k.Curve != elliptic.P256() {
		return ErrCosignKey
	}
	return nil
}

// PublicKeyPEM is the key of a chain's leaf, as `cosign verify-attestation
// --key` reads it, and a hint that names it.
func PublicKeyPEM(chain []*x509.Certificate) (pemText, hint string, err error) {
	if len(chain) == 0 {
		return "", "", errors.New("the certificate chain is empty")
	}
	der, err := x509.MarshalPKIXPublicKey(chain[0].PublicKey)
	if err != nil {
		return "", "", err
	}
	h := sha256.Sum256(der)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), hex.EncodeToString(h[:]), nil
}
