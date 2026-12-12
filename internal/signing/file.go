// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
)

// FileBackend signs with PEM private keys in a directory, named by file. It is
// for testing and evaluation: the key is in a file, not in a key service. Each
// call reads the file again, so a key can be replaced without a restart.
type FileBackend struct{ Dir string }

func (b *FileBackend) SignDigest(_ context.Context, ref string, a Algorithm, digest []byte) ([]byte, error) {
	if CheckRef(File, ref) != nil {
		return nil, errors.New("the key file name is not valid")
	}
	raw, err := os.ReadFile(filepath.Join(b.Dir, ref))
	if err != nil {
		return nil, errors.New("the key file cannot be read")
	}
	key, err := ParsePrivateKey(raw)
	if err != nil {
		return nil, err
	}
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		if a.PSS {
			break
		}
		r, s, err := ecdsa.Sign(rand.Reader, k, digest)
		if err != nil {
			return nil, err
		}
		if len(r.Bytes()) > a.FieldBytes || len(s.Bytes()) > a.FieldBytes {
			return nil, errors.New("the key file holds a key of another curve than the certificate")
		}
		out := make([]byte, 2*a.FieldBytes)
		r.FillBytes(out[:a.FieldBytes])
		s.FillBytes(out[a.FieldBytes:])
		return out, nil
	case *rsa.PrivateKey:
		if !a.PSS {
			break
		}
		return rsa.SignPSS(rand.Reader, k, a.Hash, digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	}
	return nil, errors.New("the key file holds another kind of key than the certificate")
}

// ParsePrivateKey reads one PEM private key: PKCS#8, or SEC 1 or PKCS#1.
func ParsePrivateKey(raw []byte) (any, error) {
	b, _ := pem.Decode(raw)
	if b == nil {
		return nil, errors.New("the key file is not PEM")
	}
	switch b.Type {
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
		if err != nil {
			return nil, errors.New("the key file is not a readable private key")
		}
		return k, nil
	case "EC PRIVATE KEY":
		k, err := x509.ParseECPrivateKey(b.Bytes)
		if err != nil {
			return nil, errors.New("the key file is not a readable private key")
		}
		return k, nil
	case "RSA PRIVATE KEY":
		k, err := x509.ParsePKCS1PrivateKey(b.Bytes)
		if err != nil {
			return nil, errors.New("the key file is not a readable private key")
		}
		return k, nil
	}
	return nil, errors.New("the key file holds no unencrypted private key")
}
