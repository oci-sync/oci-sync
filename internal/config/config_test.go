// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"regexp"
	"strings"
	"testing"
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
	known := map[string]bool{"DATABASE_URL": true}
	for _, m := range regexp.MustCompile(`(?:\bg|size|pem)\("([A-Z0-9_]+)"`).FindAllStringSubmatch(string(src), -1) {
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
