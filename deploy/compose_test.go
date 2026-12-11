// SPDX-License-Identifier: Apache-2.0

package deploy

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/compose-spec/compose-go/v2/cli"
	"github.com/compose-spec/compose-go/v2/types"
)

// compose loads compose.yaml from dir as docker compose would, with these
// variables and profiles.
func compose(t *testing.T, dir string, env map[string]string, profiles ...string) *types.Project {
	t.Helper()
	var list []string
	for k, v := range env {
		list = append(list, k+"="+v)
	}
	o, err := cli.NewProjectOptions([]string{filepath.Join(dir, "compose.yaml")}, cli.WithWorkingDirectory(dir), cli.WithEnv(list), cli.WithProfiles(profiles), cli.WithResolvedPaths(true))
	if err != nil {
		t.Fatal(err)
	}
	p, err := o.LoadProject(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// devState runs ./dev.sh init in a copy of deploy/compose, with a tool that
// needs no Docker, and returns the copy.
func devState(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("no openssl")
	}
	dir := t.TempDir()
	for _, f := range []string{"compose.yaml", "dev.sh"} {
		b, err := os.ReadFile(filepath.Join("compose", f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f), b, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	tool := filepath.Join(t.TempDir(), "tool")
	if err := os.WriteFile(tool, []byte("#!/bin/sh\ncase $1 in\nkeygen) echo OCISYNC_HPKE_PUBLIC_KEY=pub; echo OCISYNC_HPKE_PRIVATE_KEY=priv ;;\nhtpasswd) cat > /dev/null; echo 'oci-sync:$2y$05$x' ;;\nesac\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "dev.sh", "init")
	cmd.Dir, cmd.Env = dir, append(os.Environ(), "TOOL="+tool)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("dev.sh init: %v\n%s", err, out)
	}
	return dir
}

// The default stack runs without a key service; --profile signing adds OpenBao and
// its agent. Both run the one image, confined, with what dev.sh made.
func TestCompose(t *testing.T) {
	dir := devState(t)
	def := compose(t, dir, nil)
	if got, want := def.ServiceNames(), []string{"api", "builder", "ldap", "mail", "postgres", "upstream", "zot"}; !slices.Equal(sorted(got), want) {
		t.Errorf("default services %v, want %v", got, want)
	}
	signing := compose(t, dir, nil, "signing")
	for _, n := range []string{"openbao", "openbao-agent"} {
		if !slices.Contains(signing.ServiceNames(), n) || slices.Contains(def.ServiceNames(), n) {
			t.Errorf("%s is not in the signing profile only", n)
		}
	}
	all := compose(t, dir, nil, "signing", "tool")
	image := ""
	for _, n := range []string{"api", "builder", "tool", "migrate"} {
		s := all.Services[n]
		if image == "" {
			image = s.Image
		}
		if s.Image != image || !s.ReadOnly || !slices.Equal(s.CapDrop, []string{"ALL"}) || !slices.Contains(s.SecurityOpt, "no-new-privileges:true") || s.User == "" || strings.HasPrefix(s.User, "0:") {
			t.Errorf("%s: %s, read-only %v, drops %v, %v, user %q", n, s.Image, s.ReadOnly, s.CapDrop, s.SecurityOpt, s.User)
		}
	}
	for n, s := range all.Services {
		if s.User == "" && n != "postgres" && n != "mail" || strings.HasPrefix(s.User, "0:") {
			t.Errorf("%s runs as %q", n, s.User)
		}
		for _, v := range s.Volumes {
			if v.Type != types.VolumeTypeBind {
				continue
			}
			if _, err := os.Stat(v.Source); err != nil {
				t.Errorf("%s mounts %s, which dev.sh does not make", n, v.Source)
			}
		}
	}
	for _, s := range all.Secrets {
		if _, err := os.Stat(s.File); err != nil {
			t.Errorf("secret %s: %v", s.Name, err)
		}
	}
	// The builder reads the token where the agent writes it.
	b, a := all.Services["builder"], all.Services["openbao-agent"]
	token := *b.Environment["OCISYNC_SIGN_VAULT_TOKEN_PATH"]
	if src := mountedFrom(b, token); src == "" || src != mountedFrom(a, "/agent/token") {
		t.Errorf("the builder reads %s from %q, the agent writes it to %q", token, src, mountedFrom(a, "/agent/token"))
	}
	hcl, err := os.ReadFile(filepath.Join(dir, "state", "openbao-agent.hcl"))
	if err != nil || !strings.Contains(string(hcl), `path = "/agent/token"`) || !strings.Contains(string(hcl), `"approle"`) {
		t.Errorf("agent configuration: %v\n%s", err, hcl)
	}
	// The end-to-end tests start the same images.
	raw, _ := os.ReadFile(filepath.Join(dir, "compose.yaml"))
	images := regexp.MustCompile(`(?m)image: (\S+@sha256:[0-9a-f]{64})$`).FindAllString(string(raw), -1)
	for _, n := range []string{"postgres", "zot", "glauth", "openbao"} {
		if !slices.ContainsFunc(images, func(s string) bool { return strings.Contains(s, "/"+n+":") || strings.Contains(s, " "+n+":") }) {
			t.Errorf("no pinned image for %s", n)
		}
	}
}

// In production every address outside comes from .env; nothing else changes.
func TestComposeProduction(t *testing.T) {
	dir := devState(t)
	env := map[string]string{"IMAGE": "ghcr.io/oci-sync/oci-sync:1.2.3@sha256:" + strings.Repeat("a", 64), "STATE": "/srv/oci-sync/state", "APP_UID": "990", "APP_GID": "990",
		"API_LISTEN": "0.0.0.0:443", "REGISTRY_HOST": "registry.internal", "REGISTRY_USER": "robot", "LDAP_URL": "ldaps://ldap.corp.example",
		"LDAP_BIND_DN": "cn=oci-sync,dc=corp", "LDAP_BASE_DN": "dc=corp", "LDAP_USER_FILTER": "(&(objectClass=person)(uid=%s))", "SMTP_HOST": "smtp.corp.example",
		"SMTP_PORT": "587", "SMTP_FROM": "oci-sync@corp.example", "BAO_ADDR": "https://vault.corp.example:8200", "PROXY_URL": "http://proxy.corp.example:3128",
		"DIRECT": "false", "ATTESTATION_FORMATS": "notation"}
	p := compose(t, dir, env, "signing")
	api, b, agent := p.Services["api"], p.Services["builder"], p.Services["openbao-agent"]
	for s, want := range map[*types.ServiceConfig]map[string]string{
		&api: {"OCISYNC_REGISTRY_HOST": "registry.internal", "OCISYNC_LDAP_URL": "ldaps://ldap.corp.example", "OCISYNC_LDAP_BIND_DN": "cn=oci-sync,dc=corp",
			"OCISYNC_LDAP_BASE_DN": "dc=corp", "OCISYNC_LDAP_USER_FILTER": "(&(objectClass=person)(uid=%s))"},
		&b: {"OCISYNC_REGISTRY_HOST": "registry.internal", "OCISYNC_REGISTRY_USER": "robot", "OCISYNC_SIGN_VAULT_ADDR": "https://vault.corp.example:8200",
			"OCISYNC_SMTP_HOST": "smtp.corp.example", "OCISYNC_SMTP_PORT": "587", "OCISYNC_SMTP_FROM": "oci-sync@corp.example", "OCISYNC_PROXY_URL": "http://proxy.corp.example:3128",
			"OCISYNC_FEEDS_DIRECT": "false", "OCISYNC_MAVEN_DIRECT": "false", "OCISYNC_ATTESTATION_FORMATS": "notation"},
		&agent: {"BAO_ADDR": "https://vault.corp.example:8200"},
	} {
		for k, v := range want {
			if got := s.Environment[k]; got == nil || *got != v {
				t.Errorf("%s: %s=%v, want %s", s.Name, k, got, v)
			}
		}
	}
	for _, s := range []types.ServiceConfig{api, b, agent} {
		if s.Name != "openbao-agent" && s.Image != env["IMAGE"] || s.User != "990:990" {
			t.Errorf("%s: %s as %s", s.Name, s.Image, s.User)
		}
		for _, v := range s.Volumes {
			if v.Type == types.VolumeTypeBind && !strings.HasPrefix(v.Source, "/srv/oci-sync/state") {
				t.Errorf("%s mounts %s", s.Name, v.Source)
			}
		}
	}
	if len(api.Ports) != 1 || api.Ports[0].HostIP != "0.0.0.0" || api.Ports[0].Published != "443" || api.Ports[0].Target != 8443 {
		t.Errorf("%+v", api.Ports)
	}
	if p.Secrets["pg"].File != "/srv/oci-sync/state/pg.pw" {
		t.Errorf("%+v", p.Secrets["pg"])
	}
	// Each OCISYNC_ variable is one the program reads.
	src, err := os.ReadFile("../internal/config/config.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range p.Services {
		for k := range s.Environment {
			n, ok := strings.CutPrefix(k, "OCISYNC_")
			reads := strings.Contains(string(src), `"`+n+`"`) || strings.Contains(string(src), `"`+strings.TrimSuffix(n, "_FILE")+`"`)
			if ok && !reads && n != "DATABASE_URL_FILE" {
				t.Errorf("%s: nothing reads %s", s.Name, k)
			}
		}
	}
}

func mountedFrom(s types.ServiceConfig, path string) string {
	for _, v := range s.Volumes {
		if rel, ok := strings.CutPrefix(path, v.Target+"/"); ok {
			return filepath.Join(v.Source, rel)
		}
	}
	return ""
}

func sorted(l []string) []string {
	l = slices.Clone(l)
	slices.Sort(l)
	return l
}
