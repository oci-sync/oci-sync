// SPDX-License-Identifier: Apache-2.0

// Package tlsroots holds the CAs that every TLS connection of OCI Sync trusts,
// unless a setting gives that connection CAs of its own: the system's, and
// those of OCISYNC_CA_FILE, such as an enterprise's root CA. They are added once,
// at startup, before any connection is made.
package tlsroots

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"sync"
)

var (
	mu    sync.RWMutex
	extra []*x509.Certificate
)

// Add trusts every certificate of a PEM bundle, in addition to the system's
// CAs. Anything in it but certificates is refused: a private key there is a
// mistake that should not go unnoticed. It returns how many it added.
func Add(bundle []byte) (int, error) {
	var certs []*x509.Certificate
	for rest := bundle; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return 0, fmt.Errorf("it holds a %s: only certificates belong there", b.Type)
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return 0, fmt.Errorf("certificate %d: %w", len(certs)+1, err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return 0, errors.New("it holds no PEM certificate")
	}
	mu.Lock()
	defer mu.Unlock()
	extra = append(extra, certs...)
	return len(certs), nil
}

// Pool returns a new pool of the system's CAs and the added ones, for a caller
// that may add more to it.
func Pool() *x509.CertPool {
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	mu.RLock()
	defer mu.RUnlock()
	for _, c := range extra {
		pool.AddCert(c)
	}
	return pool
}

// Apply gives t the system's and the added CAs, unless it has CAs of its own.
func Apply(t *tls.Config) {
	if t == nil || t.RootCAs != nil {
		return
	}
	mu.RLock()
	n := len(extra)
	mu.RUnlock()
	if n > 0 {
		t.RootCAs = Pool()
	}
}

// ForgetForTests forgets the added CAs.
func ForgetForTests() {
	mu.Lock()
	defer mu.Unlock()
	extra = nil
}
