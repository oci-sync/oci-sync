// SPDX-License-Identifier: Apache-2.0

package config

import (
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Load reads every variable of Vars and no other, and every other place that
// reads one is in the table too: the configuration reference is made from it.
func TestVarsAreRead(t *testing.T) {
	known := map[string]Var{}
	for _, v := range Vars {
		if _, dup := known[v.Name]; dup {
			t.Errorf("OCISYNC_%s is twice in Vars", v.Name)
		}
		known[v.Name] = v
	}
	read := map[string]bool{}
	name := regexp.MustCompile(`OCISYNC_([A-Z][A-Z0-9_]*[A-Z0-9])\b`) // not a prefix, as in "OCISYNC_LDAP_%s"
	for _, dir := range []string{".", "../../cmd/oci-sync", "../../cmd/oci-sync-p11", "../auth"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") || strings.HasSuffix(f, "vars.go") {
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range name.FindAllStringSubmatch(string(b), -1) {
				read[m[1]] = true
			}
			if f == "config.go" {
				for _, m := range regexp.MustCompile(`\b(?:g|on|size|pem|set)\("([A-Z0-9_]+)"\)`).FindAllStringSubmatch(string(b), -1) {
					read[m[1]] = true
				}
				for _, list := range regexp.MustCompile(`(?s)\[\]string\{(.*?)\}`).FindAllStringSubmatch(string(b), -1) {
					for _, m := range regexp.MustCompile(`"([A-Z][A-Z0-9_]+)"`).FindAllStringSubmatch(list[1], -1) {
						read[m[1]] = true
					}
				}
			}
		}
	}
	if len(read) < 80 {
		t.Fatalf("only %d variables found", len(read))
	}
	for n := range read {
		if _, ok := known[n]; !ok {
			if _, ok := known[strings.TrimSuffix(n, "_FILE")]; !ok {
				t.Errorf("OCISYNC_%s is read, but not in Vars", n)
			}
		}
	}
	for n := range known {
		if !read[n] {
			t.Errorf("nothing reads OCISYNC_%s", n)
		}
	}
}

// Each variable is explained, and links only to pages that exist.
func TestVarsDocumented(t *testing.T) {
	names := map[string]bool{}
	for _, v := range Vars {
		names[v.Name] = true
	}
	for _, v := range Vars {
		if !strings.HasSuffix(v.Doc, ".") || v.Type == "" || !slices.Contains([]string{API, Builder, Both, Migrate, Sidecar}, v.Role) {
			t.Errorf("%+v", v)
		}
		if v.Switch != "" && !names[v.Switch] {
			t.Errorf("OCISYNC_%s: no switch %s", v.Name, v.Switch)
		}
		if v.See != nil {
			page, _, _ := strings.Cut(v.See.Page, "#")
			_, err1 := os.Stat("../../docs/content" + page + ".md")
			_, err2 := os.Stat("../../docs/content" + page + "/_index.md")
			if err1 != nil && err2 != nil {
				t.Errorf("OCISYNC_%s: no page %s", v.Name, v.See.Page)
			}
		}
	}
}

// The documentation names no variable that nothing reads.
func TestDocsNameKnownVariables(t *testing.T) {
	known := map[string]bool{}
	for _, v := range Vars {
		known[v.Name] = true
	}
	docs := []string{"../../README.md", "../../SECURITY.md", "../../CONTRIBUTING.md", "../../deploy/compose/README.md", "../../deploy/helm/oci-sync/README.md"}
	err := filepath.WalkDir("../../docs/content", func(p string, d fs.DirEntry, err error) error {
		if err == nil && strings.HasSuffix(p, ".md") {
			docs = append(docs, p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(docs) < 20 {
		t.Fatalf("only %d pages", len(docs))
	}
	for _, p := range docs {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile("OCISYNC_([A-Z0-9_]+)").FindAllStringSubmatch(string(b), -1) {
			n := m[1]
			if strings.HasSuffix(n, "_") { // a prefix, such as OCISYNC_FEED_*
				if !slices.ContainsFunc(Vars, func(v Var) bool { return strings.HasPrefix(v.Name, n) }) {
					t.Errorf("%s: nothing reads OCISYNC_%s*", p, n)
				}
				continue
			}
			if !known[n] && !known[strings.TrimSuffix(n, "_FILE")] && !strings.HasPrefix(n, "TEST_") && n != "X" && n != "X_FILE" {
				t.Errorf("%s: nothing reads OCISYNC_%s", p, n)
			}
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
		{"concurrency without clamd", Builder, map[string]string{"MALWARE_CONCURRENCY": "8"}, "OCISYNC_MALWARE_CONCURRENCY: set, but OCISYNC_CLAMD_ADDRESS is not", nil},
		{"clamd without a port", Builder, map[string]string{"CLAMD_ADDRESS": "clamav"}, "OCISYNC_CLAMD_ADDRESS must be the host:port", nil},
		{"too many at once", Builder, map[string]string{"CLAMD_ADDRESS": "clamav:3310", "MALWARE_CONCURRENCY": "65"}, "OCISYNC_MALWARE_CONCURRENCY must be from 1 to 64", nil},
		{"a clamd", Builder, map[string]string{"CLAMD_ADDRESS": "clamav:3310"}, "",
			func(c *Config) bool {
				return c.Malware != nil && c.Malware.Address == "clamav:3310" && c.Malware.Concurrency == 4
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

// The log level is one of four names, info when unset.
func TestLogLevel(t *testing.T) {
	for v, want := range map[string]slog.Level{"": slog.LevelInfo, "debug": slog.LevelDebug, "info": slog.LevelInfo, "warn": slog.LevelWarn, "error": slog.LevelError} {
		t.Setenv("OCISYNC_LOG_LEVEL", v)
		if got, err := LogLevel(); err != nil || got != want {
			t.Errorf("%q: %v %v", v, got, err)
		}
	}
	for _, v := range []string{"DEBUG", "warning", "warn+2", "0"} {
		t.Setenv("OCISYNC_LOG_LEVEL", v)
		if _, err := LogLevel(); err == nil || !strings.Contains(err.Error(), "OCISYNC_LOG_LEVEL") {
			t.Errorf("%q: %v", v, err)
		}
	}
}
