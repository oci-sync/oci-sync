// SPDX-License-Identifier: Apache-2.0

package tlsroots

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// ca makes a root CA, and a server certificate for 127.0.0.1 that it issued.
func ca(t *testing.T, name string) (root []byte, server tls.Certificate) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(der)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "server"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, caCert, &leafKey.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}
}

func TestAdd(t *testing.T) {
	t.Cleanup(ForgetForTests)
	a, _ := ca(t, "a")
	b, _ := ca(t, "b")
	if n, err := Add(append(append([]byte("# the enterprise roots\n"), a...), b...)); n != 2 || err != nil {
		t.Errorf("%d %v", n, err)
	}
	for in, want := range map[string]string{
		"":                  "no PEM certificate",
		"not a certificate": "no PEM certificate",
		string(a) + "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n": "holds a PRIVATE KEY",
		"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n":             "certificate 1",
	} {
		if _, err := Add([]byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", in, err)
		}
	}
	if len(extra) != 2 {
		t.Errorf("a refused bundle added %d", len(extra)-2)
	}
}

// A server whose certificate the added CA issued is trusted; nothing changes
// for a connection that has CAs of its own, or before anything is added.
func TestTrust(t *testing.T) {
	t.Cleanup(ForgetForTests)
	root, cert := ca(t, "enterprise")
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()
	get := func(c *tls.Config) error {
		resp, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: c}}).Get(srv.URL)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}

	c := &tls.Config{}
	Apply(c)
	if c.RootCAs != nil || get(c) == nil {
		t.Fatal("trusted before the CA was added")
	}
	if _, err := Add(root); err != nil {
		t.Fatal(err)
	}
	Apply(c)
	if err := get(c); err != nil {
		t.Errorf("the added CA: %v", err)
	}
	if err := get(&tls.Config{RootCAs: Pool()}); err != nil {
		t.Errorf("Pool: %v", err)
	}
	own := &tls.Config{RootCAs: x509.NewCertPool()}
	Apply(own)
	if get(own) == nil {
		t.Error("a connection with CAs of its own trusts the added one too")
	}
	Apply(nil)
}
