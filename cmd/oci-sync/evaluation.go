// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"

	"ocisync/internal/audit"
	"ocisync/internal/auth"
	"ocisync/internal/config"
	"ocisync/internal/db"
	"ocisync/internal/db/gen"
	"ocisync/internal/jobs"
	"ocisync/internal/secrets"
)

// bootstrapAdmin creates the local administrator at the first start. A
// generated password is logged this once.
func bootstrapAdmin(ctx context.Context, store *db.Store, a config.Admin) error {
	pw, err := auth.EnsureAdmin(ctx, store, a.Username, a.Password)
	if err != nil {
		return fmt.Errorf("the local administrator: %w", err)
	}
	if pw != "" {
		slog.Warn("created the local administrator; its password is shown only this once, set OCISYNC_ADMIN_PASSWORD_FILE to choose it",
			"username", a.Username, "password", pw)
	}
	return nil
}

// recordSwitches writes what the builder was started with where the API reads
// it, and records a change in the audit log. Signing turned on re-signs what
// the active key has not signed yet; what was pushed unsigned waits for the
// backfill that a platform admin starts.
func recordSwitches(ctx context.Context, store *db.Store, client *jobs.Client, cfg *config.Config) error {
	sign, email, hooks, mal := cfg.Sign.Enabled, cfg.Scan.Email, cfg.Scan.Webhooks, cfg.Malware != nil
	return audit.ChangeTx(audit.System(ctx), store, func(tx pgx.Tx, q *gen.Queries) (*audit.Entry, error) {
		if err := q.LockSigning(ctx); err != nil {
			return nil, err
		}
		old, err := q.LockPlatformSettings(ctx)
		if err != nil {
			return nil, err
		}
		if err := q.SetSignImages(ctx, sign); err != nil {
			return nil, err
		}
		if err := q.SetBuilderSwitches(ctx, gen.SetBuilderSwitchesParams{EmailEnabled: email, WebhooksEnabled: hooks}); err != nil {
			return nil, err
		}
		if err := q.SetMalwareEnabled(ctx, mal); err != nil {
			return nil, err
		}
		if old.SignImages == sign && old.EmailEnabled == email && old.WebhooksEnabled == hooks && old.MalwareEnabled == mal {
			return nil, nil
		}
		if sign && !old.SignImages {
			if _, err := client.InsertTx(ctx, tx, jobs.Resign{}, nil); err != nil {
				return nil, err
			}
		}
		return &audit.Entry{Action: "builder.switches", Target: "platform",
			Before: audit.State{"signing": old.SignImages, "email": old.EmailEnabled, "webhooks": old.WebhooksEnabled, "malwareScan": old.MalwareEnabled},
			After:  audit.State{"signing": sign, "email": email, "webhooks": hooks, "malwareScan": mal}}, nil
	})
}

// runInit makes what deploy/compose needs, once: a CA and certificates for
// the API and the test registry, passwords and database addresses, the key
// pair for registry credentials, the test registry's configuration, and a
// signing key file with its chain, for trying signing. It runs as the image's
// user, in a volume only that user can open.
func runInit(dir string) error {
	// PostgreSQL reads its password as another user: it may pass through.
	if err := os.MkdirAll(dir, 0o711); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o711); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, "done")); err == nil {
		fmt.Println("already initialized:", dir)
		return nil
	}
	// Files of an operator, or of an init that failed halfway, are never
	// replaced: a password here may already be another's.
	for _, n := range initFiles {
		if _, err := os.Lstat(filepath.Join(dir, n)); err == nil {
			return fmt.Errorf("%s holds %s but was not initialized: init replaces nothing. Remove what it made, or create %s/done to keep your own files", dir, n, dir)
		}
	}
	w := func(name string, body []byte, mode os.FileMode) error {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return err
		}
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			return err
		}
		_, err = f.Write(body)
		return errors.Join(err, f.Close(), os.Chmod(p, mode))
	}
	var errs []error
	put := func(name string, body []byte) { errs = append(errs, w(name, body, 0o600)) }
	random := func() string {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		return hex.EncodeToString(b)
	}

	ca, caKey, err := newCert(nil, nil, pkix.Name{Organization: []string{"OCI Sync"}, CommonName: "Compose CA"}, true, nil, nil)
	if err != nil {
		return err
	}
	put("ca.pem", ca.pem)
	put("ca.key", caKey)
	for name, hosts := range map[string][]string{"api": {"localhost", "api"}, "zot": {"zot.test", "zot", "localhost"}} {
		c, k, err := newCert(ca, caKey, pkix.Name{CommonName: hosts[0]}, false, hosts, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
		if err != nil {
			return err
		}
		put(name+".pem", c.pem)
		put(name+".key", k)
	}

	pg, app, zot := random(), random(), random()
	errs = append(errs, w("pg.pw", []byte(pg+"\n"), 0o644))
	put("app.pw", []byte(app+"\n"))
	put("owner.url", []byte("postgres://owner:"+pg+"@postgres:5432/ocisync?sslmode=disable\n"))
	put("app.url", []byte("postgres://oci_sync:"+app+"@postgres:5432/ocisync?sslmode=disable\n"))

	pub, priv, err := secrets.GenerateHPKE()
	if err != nil {
		return err
	}
	put("hpke.pub", []byte(pub+"\n"))
	put("hpke.key", []byte(priv+"\n"))

	put("zot.pw", []byte(zot+"\n"))
	h, err := bcrypt.GenerateFromPassword([]byte(zot), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	put("htpasswd", []byte("oci-sync:"+string(h)+"\n"))
	put("zot.json", []byte(`{"storage": {"rootDirectory": "/home/nonroot"}, "log": {"level": "warn"},
 "http": {"address": "0.0.0.0", "port": "5000", "compat": ["docker2s2"], "tls": {"cert": "/state/zot.pem", "key": "/state/zot.key"},
  "auth": {"htpasswd": {"path": "/state/htpasswd"}}},
 "extensions": {"search": {"enable": true}, "ui": {"enable": true}}}
`))

	// A signing key for testing, with a certificate Notation accepts: a leaf for
	// code signing, issued by a CA of its own.
	sca, scaKey, err := newCert(nil, nil, pkix.Name{Organization: []string{"OCI Sync"}, CommonName: "Evaluation signing CA"}, true, nil, nil)
	if err != nil {
		return err
	}
	leaf, leafKey, err := newCert(sca, scaKey, pkix.Name{Organization: []string{"OCI Sync"}, CommonName: "Evaluation signer"}, false, nil, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning})
	if err != nil {
		return err
	}
	put("signing/evaluation.key", leafKey)
	put("signing/evaluation-chain.pem", append(leaf.pem, sca.pem...))
	put("signing/evaluation-ca.pem", sca.pem)

	if err := errors.Join(errs...); err != nil {
		return err
	}
	if err := w("done", nil, 0o600); err != nil {
		return err
	}
	fmt.Println("initialized:", dir)
	return nil
}

// initFiles is what runInit writes.
var initFiles = []string{"ca.pem", "ca.key", "api.pem", "api.key", "zot.pem", "zot.key", "pg.pw", "app.pw", "owner.url", "app.url", "hpke.pub", "hpke.key",
	"zot.pw", "htpasswd", "zot.json", "signing/evaluation.key", "signing/evaluation-chain.pem", "signing/evaluation-ca.pem"}

type cert struct {
	c   *x509.Certificate
	pem []byte
}

// newCert issues an ECDSA P-256 certificate: a CA when parent is nil and ca is
// set, otherwise one signed by parent. It returns the key as PKCS#8 PEM.
func newCert(parent *cert, parentKey []byte, subject pkix.Name, ca bool, hosts []string, usage []x509.ExtKeyUsage) (*cert, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: subject, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(0, 0, 825),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: usage, BasicConstraintsValid: true}
	if ca {
		tmpl.IsCA, tmpl.MaxPathLenZero, tmpl.KeyUsage = true, true, x509.KeyUsageCertSign|x509.KeyUsageCRLSign
	} else {
		tmpl.NotAfter = now.AddDate(1, 0, 0)
	}
	for _, h := range hosts {
		tmpl.DNSNames = append(tmpl.DNSNames, h)
	}
	if len(hosts) > 0 {
		tmpl.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}
	}
	issuer, signer := tmpl, any(key)
	if parent != nil {
		b, _ := pem.Decode(parentKey)
		pk, err := x509.ParsePKCS8PrivateKey(b.Bytes)
		if err != nil {
			return nil, nil, err
		}
		issuer, signer = parent.c, pk
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, key.Public(), signer)
	if err != nil {
		return nil, nil, err
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	k, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return &cert{c, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})},
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k}), nil
}
