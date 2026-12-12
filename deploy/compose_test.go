// SPDX-License-Identifier: Apache-2.0

package deploy

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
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

// devState runs ./dev.sh init in a copy of deploy/compose, with oci-sync init
// run here rather than in Docker, and returns the copy and dev.sh's variables.
func devState(t *testing.T) (string, map[string]string) {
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
	bin := filepath.Join(t.TempDir(), "oci-sync")
	if out, err := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), "build", "-o", bin, "../cmd/oci-sync").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	cmd := exec.Command("sh", "dev.sh", "init")
	cmd.Dir, cmd.Env = dir, append(os.Environ(), "INIT="+bin+" init state")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("dev.sh init: %v\n%s", err, out)
	}
	out, err := exec.Command("sh", filepath.Join(dir, "dev.sh"), "env").Output()
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		k, v, _ := strings.Cut(l, "=")
		env[k] = v
	}
	return dir, env
}

// docker compose up, with nothing set: OCI Sync, PostgreSQL and Zot, in named
// volumes, and every switch to a service outside off.
func TestComposeMinimal(t *testing.T) {
	dir, _ := devState(t)
	p := compose(t, dir, nil)
	if got, want := sorted(p.ServiceNames()), []string{"api", "builder", "init", "migrate", "postgres", "zot"}; !slices.Equal(got, want) {
		t.Errorf("default services %v, want %v", got, want)
	}
	if p.Services["init"].Build == nil || p.Services["init"].Image != p.Services["api"].Image {
		t.Errorf("init builds %+v as %s", p.Services["init"].Build, p.Services["init"].Image)
	}
	for n, s := range p.Services {
		for _, v := range s.Volumes {
			if v.Type != types.VolumeTypeVolume {
				t.Errorf("%s mounts %s %s", n, v.Type, v.Source)
			}
		}
	}
	for n, want := range map[string]map[string]string{
		"api": {"OCISYNC_LDAP_ENABLED": "false", "OCISYNC_ADMIN_USERNAME": "admin", "OCISYNC_ADMIN_PASSWORD_FILE": "", "OCISYNC_LDAP_URL": "", "OCISYNC_LDAP_CA_FILE": ""},
		"builder": {"OCISYNC_SIGNING_ENABLED": "false", "OCISYNC_EMAIL_ENABLED": "false", "OCISYNC_WEBHOOKS_ENABLED": "false", "OCISYNC_SIGN_KEY_DIR": "", "OCISYNC_SIGN_VAULT_ADDR": "", "OCISYNC_SIGN_VAULT_TOKEN_PATH": "", "OCISYNC_SMTP_HOST": "", "OCISYNC_SMTP_CA_FILE": "",
			"OCISYNC_MALWARE_ENABLED": "false", "OCISYNC_CLAMD_ADDRESS": ""},
	} {
		for k, v := range want {
			if got := p.Services[n].Environment[k]; got == nil || *got != v {
				t.Errorf("%s: %s=%v, want %q", n, k, got, v)
			}
		}
	}
	// What the services read, init makes.
	state := filepath.Join(dir, "state")
	for n, s := range p.Services {
		for k, v := range s.Environment {
			if v != nil && strings.HasPrefix(*v, "/state/") && n != "builder" || k == "OCISYNC_DATABASE_URL_FILE" {
				if _, err := os.Stat(filepath.Join(state, strings.TrimPrefix(*v, "/state/"))); err != nil {
					t.Errorf("%s: %s: %v", n, k, err)
				}
			}
		}
	}
	for _, f := range []string{"zot.json", "htpasswd", "signing/evaluation.key", "signing/evaluation-chain.pem"} {
		if _, err := os.Stat(filepath.Join(state, f)); err != nil {
			t.Error(err)
		}
	}
}

// --profile malware adds clamd and freshclam, with a database that persists.
// The builder waits for it to be healthy, and only when it is there.
func TestComposeMalware(t *testing.T) {
	dir, _ := devState(t)
	if d := compose(t, dir, nil).Services["builder"].DependsOn["clamav"]; d.Required {
		t.Errorf("without the profile the builder waits for clamav: %+v", d)
	}
	p := compose(t, dir, map[string]string{"MALWARE_ENABLED": "true", "CLAMD_ADDRESS": "clamav:3310"}, "malware")
	c, ok := p.Services["clamav"]
	if !ok {
		t.Fatal("no clamav")
	}
	if !strings.HasPrefix(c.Image, "clamav/clamav:") || !strings.Contains(c.Image, "@sha256:") || c.HealthCheck == nil || c.MemLimit < 1<<30 {
		t.Errorf("%s %+v %d", c.Image, c.HealthCheck, c.MemLimit)
	}
	if len(c.Volumes) != 1 || c.Volumes[0].Source != "clamav-db" || c.Volumes[0].Target != "/var/lib/clamav" {
		t.Errorf("%+v", c.Volumes)
	}
	// clamd accepts as large a file as the builder sends.
	if got := c.Environment["CLAMD_CONF_StreamMaxLength"]; got == nil || *got != "100M" {
		t.Errorf("StreamMaxLength %v", got)
	}
	b := p.Services["builder"]
	for k, v := range map[string]string{"OCISYNC_MALWARE_ENABLED": "true", "OCISYNC_CLAMD_ADDRESS": "clamav:3310"} {
		if got := b.Environment[k]; got == nil || *got != v {
			t.Errorf("%s=%v", k, got)
		}
	}
	if d, ok := b.DependsOn["clamav"]; !ok || d.Condition != types.ServiceConditionHealthy {
		t.Errorf("%+v", b.DependsOn)
	}
}

// The default stack runs without a key service; --profile signing adds OpenBao and
// its agent. Both run the one image, confined, with what dev.sh made.
func TestCompose(t *testing.T) {
	dir, dev := devState(t)
	def := compose(t, dir, dev, "dev")
	if got, want := def.ServiceNames(), []string{"api", "builder", "init", "ldap", "mail", "migrate", "postgres", "upstream", "zot"}; !slices.Equal(sorted(got), want) {
		t.Errorf("development services %v, want %v", got, want)
	}
	for n, want := range map[string]map[string]string{
		"api":     {"OCISYNC_LDAP_ENABLED": "true", "OCISYNC_LDAP_CA_FILE": "/state/ca.pem", "OCISYNC_LDAP_BIND_PASSWORD_FILE": "/state/ldap.pw", "OCISYNC_ADMIN_PASSWORD_FILE": "/state/admin.pw"},
		"builder": {"OCISYNC_EMAIL_ENABLED": "true", "OCISYNC_SMTP_HOST": "mail", "OCISYNC_SMTP_CA_FILE": "/state/ca.pem", "OCISYNC_SIGNING_ENABLED": "false"},
	} {
		for k, v := range want {
			if got := def.Services[n].Environment[k]; got == nil || *got != v {
				t.Errorf("%s: %s=%v, want %q", n, k, got, v)
			}
		}
	}
	signing := compose(t, dir, dev, "dev", "signing")
	for _, n := range []string{"openbao", "openbao-agent"} {
		if !slices.Contains(signing.ServiceNames(), n) || slices.Contains(def.ServiceNames(), n) {
			t.Errorf("%s is not in the signing profile only", n)
		}
	}
	all := compose(t, dir, dev, "dev", "signing", "tool")
	image := ""
	for _, n := range []string{"api", "builder", "tool", "migrate", "init"} {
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
	// The builder reads the token where the agent writes it.
	with := map[string]string{"SIGNING_ENABLED": "true", "BAO_ADDR": "https://openbao:8200"}
	for k, v := range dev {
		with[k] = v
	}
	all = compose(t, dir, with, "dev", "signing")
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
	dir, _ := devState(t)
	env := map[string]string{"LDAP_ENABLED": "true", "EMAIL_ENABLED": "true", "SIGNING_ENABLED": "true", "ADMIN_PASSWORD_FILE": "/state/admin.pw", "IMAGE": "ghcr.io/oci-sync/oci-sync:1.2.3@sha256:" + strings.Repeat("a", 64), "STATE": "/srv/oci-sync/state", "APP_UID": "990", "APP_GID": "990",
		"API_LISTEN": "0.0.0.0:443", "REGISTRY_HOST": "registry.internal", "REGISTRY_USER": "robot", "LDAP_URL": "ldaps://ldap.corp.example",
		"LDAP_BIND_DN": "cn=oci-sync,dc=corp", "LDAP_BASE_DN": "dc=corp", "LDAP_USER_FILTER": "(&(objectClass=person)(uid=%s))", "SMTP_HOST": "smtp.corp.example",
		"SMTP_PORT": "587", "SMTP_FROM": "oci-sync@corp.example", "BAO_ADDR": "https://vault.corp.example:8200", "PROXY_URL": "http://proxy.corp.example:3128",
		"DIRECT": "false", "ATTESTATION_FORMATS": "notation"}
	p := compose(t, dir, env, "signing")
	api, b, agent := p.Services["api"], p.Services["builder"], p.Services["openbao-agent"]
	for s, want := range map[*types.ServiceConfig]map[string]string{
		&api: {"OCISYNC_REGISTRY_HOST": "registry.internal", "OCISYNC_LDAP_URL": "ldaps://ldap.corp.example", "OCISYNC_LDAP_BIND_DN": "cn=oci-sync,dc=corp",
			"OCISYNC_LDAP_BASE_DN": "dc=corp", "OCISYNC_LDAP_USER_FILTER": "(&(objectClass=person)(uid=%s))", "OCISYNC_LDAP_ENABLED": "true", "OCISYNC_LDAP_CA_FILE": "/state/ca.pem",
			"OCISYNC_ADMIN_PASSWORD_FILE": "/state/admin.pw"},
		&b: {"OCISYNC_REGISTRY_HOST": "registry.internal", "OCISYNC_REGISTRY_USER": "robot", "OCISYNC_SIGN_VAULT_ADDR": "https://vault.corp.example:8200",
			"OCISYNC_SMTP_HOST": "smtp.corp.example", "OCISYNC_SMTP_PORT": "587", "OCISYNC_SMTP_FROM": "oci-sync@corp.example", "OCISYNC_PROXY_URL": "http://proxy.corp.example:3128",
			"OCISYNC_FEEDS_DIRECT": "false", "OCISYNC_MAVEN_DIRECT": "false", "OCISYNC_ATTESTATION_FORMATS": "notation",
			"OCISYNC_SIGNING_ENABLED": "true", "OCISYNC_SIGN_VAULT_TOKEN_PATH": "/agent/token", "OCISYNC_EMAIL_ENABLED": "true", "OCISYNC_SMTP_CA_FILE": "/state/ca.pem"},
		&agent: {"BAO_ADDR": "https://vault.corp.example:8200"},
	} {
		for k, v := range want {
			if got := s.Environment[k]; got == nil || *got != v {
				t.Errorf("%s: %s=%v, want %s", s.Name, k, got, v)
			}
		}
	}
	for _, s := range []types.ServiceConfig{api, b, agent, p.Services["postgres"], p.Services["init"]} {
		if s.Name != "openbao-agent" && s.Name != "postgres" && s.Image != env["IMAGE"] || s.Name != "postgres" && s.User != "990:990" {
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
	// Each OCISYNC_ variable is one the program reads.
	src, err := os.ReadFile("../internal/config/config.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range p.Services {
		for k := range s.Environment {
			n, ok := strings.CutPrefix(k, "OCISYNC_")
			base := strings.TrimSuffix(n, "_FILE")
			reads := strings.Contains(string(src), `"`+n+`"`) || strings.Contains(string(src), `"`+base+`"`) || strings.Contains(string(src), `"OCISYNC_`+base+`"`)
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
