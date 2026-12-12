// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// Every setting is in the README, and the README has no setting that nothing reads.
func TestDocumented(t *testing.T) {
	src, err := os.ReadFile("config.go")
	if err != nil {
		t.Fatal(err)
	}
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{"DATABASE_URL": true, "APP_PASSWORD": true}
	for _, m := range regexp.MustCompile(`(?:\bg|\bon|size|pem)\("([A-Z0-9_]+)"`).FindAllStringSubmatch(string(src), -1) {
		known[m[1]] = true
	}
	if len(known) < 60 {
		t.Fatalf("only %d settings found", len(known))
	}
	for n := range known {
		if !strings.Contains(string(readme), "`OCISYNC_"+n+"`") {
			t.Errorf("OCISYNC_%s is not in the README", n)
		}
	}
	for _, m := range regexp.MustCompile("OCISYNC_([A-Z0-9_]+)").FindAllStringSubmatch(string(readme), -1) {
		n := m[1]
		if !known[n] && !strings.HasPrefix(n, "TEST_") && !strings.HasPrefix(n, "P11_") && n != "X" && n != "X_FILE" {
			t.Errorf("nothing reads OCISYNC_%s", n)
		}
	}
}

// CycloneDX is always made, SPDX when asked for.
func TestSBOMFormats(t *testing.T) {
	t.Setenv("OCISYNC_REGISTRY_USER", "u")
	t.Setenv("OCISYNC_REGISTRY_PASSWORD", "p")
	for _, c := range []struct {
		formats, want string
		spdx          bool
	}{
		{"", "", false},
		{"cyclonedx", "", false},
		{"cyclonedx,spdx", "", true},
		{"spdx, cyclonedx", "", true},
		{"spdx", "needs cyclonedx", true},
		{"cyclonedx,swid", "lists cyclonedx", false},
	} {
		t.Setenv("OCISYNC_SBOM_FORMATS", c.formats)
		cfg, err := Load(Builder)
		var got string
		if err != nil {
			for _, line := range strings.Split(err.Error(), "\n") {
				if strings.Contains(line, "OCISYNC_SBOM_FORMATS") {
					got = line
				}
			}
		}
		if c.want == "" && got != "" || c.want != "" && !strings.Contains(got, c.want) || c.want == "" && cfg.Scan.SPDX != c.spdx {
			t.Errorf("%+v: %q %+v", c, got, cfg.Scan.SPDX)
		}
	}
}

// The internal registry takes a user and a password, or the builder's own
// cloud identity, never both.
func TestRegistryAuth(t *testing.T) {
	for _, c := range []struct{ auth, user, pass, want string }{
		{"", "", "", "_REGISTRY_PASSWORD are required"},
		{"basic", "u", "p", ""},
		{"ecr", "", "", ""},
		{"gcp", "", "", ""},
		{"ecr", "u", "p", "only for OCISYNC_REGISTRY_AUTH=basic"},
		{"azure", "", "", "must be basic, ecr or gcp"},
	} {
		t.Setenv("OCISYNC_REGISTRY_AUTH", c.auth)
		t.Setenv("OCISYNC_REGISTRY_USER", c.user)
		t.Setenv("OCISYNC_REGISTRY_PASSWORD", c.pass)
		_, err := Load(Builder)
		var got string
		if err != nil {
			for _, line := range strings.Split(err.Error(), "\n") {
				if strings.Contains(line, "OCISYNC_REGISTRY_") {
					got = line
				}
			}
		}
		if c.want == "" && got != "" || c.want != "" && !strings.Contains(got, c.want) {
			t.Errorf("%+v: %q", c, got)
		}
	}
}

// Every service outside has a switch, off by default. Off, its settings are
// refused rather than ignored; on, it must be configured (US-C2).
func TestSwitches(t *testing.T) {
	keys := t.TempDir()
	for _, c := range []struct {
		name string
		role string
		env  map[string]string
		want string // in one line of the error; empty: no line mentions a switch
		ok   func(*Config) bool
	}{
		{"all off", Builder, nil, "", func(c *Config) bool { return !c.Sign.Enabled && !c.Scan.Email && !c.Scan.Webhooks && c.Malware == nil }},
		{"clamd without malware scanning", Builder, map[string]string{"CLAMD_ADDRESS": "clamav:3310"}, "OCISYNC_CLAMD_ADDRESS: set, but OCISYNC_MALWARE_ENABLED is not true", nil},
		{"malware scanning without clamd", Builder, map[string]string{"MALWARE_ENABLED": "true"}, "needs OCISYNC_CLAMD_ADDRESS", nil},
		{"clamd without a port", Builder, map[string]string{"MALWARE_ENABLED": "true", "CLAMD_ADDRESS": "clamav"}, "needs OCISYNC_CLAMD_ADDRESS", nil},
		{"a malware limit", Builder, map[string]string{"MALWARE_ENABLED": "true", "CLAMD_ADDRESS": "clamav:3310", "MALWARE_LAYER_TIMEOUT": "1s"}, "OCISYNC_MALWARE_LAYER_TIMEOUT must be a duration from 1m0s", nil},
		{"malware scanning", Builder, map[string]string{"MALWARE_ENABLED": "true", "CLAMD_ADDRESS": "clamav:3310", "MALWARE_RESCAN_AFTER": "0s"}, "",
			func(c *Config) bool {
				m := c.Malware
				return m != nil && m.Address == "clamav:3310" && m.MaxFile == 100<<20 && m.MaxLayer == 10<<30 && m.LayerTimeout == 15*time.Minute && m.Concurrency == 4 && m.RescanAfter == 0 && m.DBMaxAge == 72*time.Hour
			}},
		{"a key service without signing", Builder, map[string]string{"SIGN_VAULT_ADDR": "https://bao:8200"}, "OCISYNC_SIGN_VAULT_ADDR: set, but OCISYNC_SIGNING_ENABLED is not true", nil},
		{"signing without a key service", Builder, map[string]string{"SIGNING_ENABLED": "true"}, "needs a key service", nil},
		{"signing with key files", Builder, map[string]string{"SIGNING_ENABLED": "true", "SIGN_KEY_DIR": keys}, "", func(c *Config) bool { return c.Sign.Enabled && c.Sign.KeyDir == keys }},
		{"key files that are not there", Builder, map[string]string{"SIGNING_ENABLED": "true", "SIGN_KEY_DIR": keys + "/no"}, "OCISYNC_SIGN_KEY_DIR must be a directory", nil},
		{"not a switch", Builder, map[string]string{"SIGNING_ENABLED": "yes"}, `OCISYNC_SIGNING_ENABLED must be true or false, not "yes"`, nil},
		{"mail without email", Builder, map[string]string{"SMTP_HOST": "smtp", "SMTP_FROM": "a@b"}, "OCISYNC_SMTP_HOST, OCISYNC_SMTP_FROM: set, but OCISYNC_EMAIL_ENABLED", nil},
		{"email without mail", Builder, map[string]string{"EMAIL_ENABLED": "true"}, "OCISYNC_EMAIL_ENABLED=true needs OCISYNC_SMTP_HOST", nil},
		{"email", Builder, map[string]string{"EMAIL_ENABLED": "true", "SMTP_HOST": "smtp", "SMTP_FROM": "a@b"}, "", func(c *Config) bool { return c.Scan.Email && c.Scan.SMTPHost == "smtp" }},
		{"webhook settings without webhooks", Builder, map[string]string{"WEBHOOKS_DIRECT": "true"}, "OCISYNC_WEBHOOKS_ENABLED is not true", nil},
		{"webhooks", Builder, map[string]string{"WEBHOOKS_ENABLED": "true", "WEBHOOKS_DIRECT": "true"}, "", func(c *Config) bool { return c.Scan.Webhooks && c.Scan.WebhooksDirect }},
		{"OIDC", Builder, map[string]string{"OIDC_ENABLED": "true"}, "OIDC sign-in is not available yet", nil},
		{"Dependency-Track", API, map[string]string{"DEPENDENCY_TRACK_ENABLED": "true"}, "Dependency-Track is not available yet", nil},
		{"no directory", API, nil, "", func(c *Config) bool { return c.LDAP == nil && c.Admin.Username == "admin" && c.Admin.Password == "" }},
		{"a directory without LDAP", API, map[string]string{"LDAP_URL": "ldaps://ldap"}, "OCISYNC_LDAP_URL: set, but OCISYNC_LDAP_ENABLED is not true", nil},
		{"LDAP without a directory", API, map[string]string{"LDAP_ENABLED": "true"}, "OCISYNC_LDAP_ENABLED=true needs OCISYNC_LDAP_URL", nil},
		{"LDAP", API, map[string]string{"LDAP_ENABLED": "true", "LDAP_URL": "ldaps://ldap", "LDAP_BIND_DN": "cn=x", "LDAP_BIND_PASSWORD": "p", "LDAP_BASE_DN": "dc=x"}, "",
			func(c *Config) bool { return c.LDAP != nil && c.LDAP.URL == "ldaps://ldap" }},
		{"a short admin password", API, map[string]string{"ADMIN_PASSWORD": "short"}, "OCISYNC_ADMIN_PASSWORD needs at least 16 characters", nil},
		{"an admin", API, map[string]string{"ADMIN_USERNAME": " Root ", "ADMIN_PASSWORD": "a-long-enough-password"}, "",
			func(c *Config) bool {
				return c.Admin.Username == "root" && c.Admin.Password == "a-long-enough-password"
			}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("OCISYNC_DATABASE_URL", "postgres://x")
			t.Setenv("OCISYNC_REGISTRY_USER", "u")
			t.Setenv("OCISYNC_REGISTRY_PASSWORD", "p")
			t.Setenv("OCISYNC_HPKE_PUBLIC_KEY", "pub")
			t.Setenv("OCISYNC_HPKE_PRIVATE_KEY", "")
			t.Setenv("OCISYNC_INSECURE_HTTP", "true")
			if c.role == Builder {
				t.Setenv("OCISYNC_HPKE_PUBLIC_KEY", "")
				t.Setenv("OCISYNC_HPKE_PRIVATE_KEY", "priv")
			}
			for k, v := range c.env {
				t.Setenv("OCISYNC_"+k, v)
			}
			cfg, err := Load(c.role)
			var got []string
			if err != nil {
				got = strings.Split(err.Error(), "\n")
			}
			if c.want == "" && err != nil {
				t.Fatalf("%v", err)
			}
			if c.want != "" && !slices.ContainsFunc(got, func(l string) bool { return strings.Contains(l, c.want) }) {
				t.Fatalf("got %q, want a line with %q", got, c.want)
			}
			if c.ok != nil && !c.ok(cfg) {
				t.Errorf("%+v", cfg)
			}
		})
	}
}
