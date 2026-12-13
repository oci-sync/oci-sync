// SPDX-License-Identifier: Apache-2.0

package deploy

import (
	"bytes"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"ocisync/internal/signing"

	"sigs.k8s.io/yaml"
)

// The documentation shows these files as they are: they must work.

// The production values, and the HSM ones added to them, render.
func TestHelmExamples(t *testing.T) {
	prod, err := os.ReadFile("helm/examples/production.yaml")
	if err != nil {
		t.Fatal(err)
	}
	r := load(t, string(prod))
	var env []string
	for _, e := range r.bld.Spec.Template.Spec.Containers[0].Env {
		env = append(env, e.Name+"="+e.Value)
	}
	for _, want := range []string{"OCISYNC_SIGN_VAULT_TOKEN_PATH=/vault/secrets/token", "OCISYNC_SIGN_VAULT_CA_FILE=/etc/oci-sync/ca/vault.pem", "OCISYNC_PROXY_URL=http://proxy.corp.example:3128", "OCISYNC_REGISTRY_CA_FILE=/etc/oci-sync/ca/registry.pem"} {
		if !slices.Contains(env, want) {
			t.Errorf("%s is missing from %v", want, env)
		}
	}
	hsm, err := os.ReadFile("helm/examples/pkcs11.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if r := load(t, base+string(hsm)); len(r.bld.Spec.Template.Spec.InitContainers) != 1 || r.bld.Spec.Template.Spec.InitContainers[0].Name != "pkcs11" {
		t.Errorf("no sidecar: %+v", r.bld.Spec.Template.Spec.InitContainers)
	}
}

// Each External Secrets example makes the chart's three Secrets, with the keys
// the production values expect, and nothing else.
func TestExternalSecretsExamples(t *testing.T) {
	want := map[string][]string{
		"oci-sync-migrate": {"DATABASE_URL"},
		"oci-sync-api":     {"DATABASE_URL", "LDAP_BIND_PASSWORD", "HPKE_PUBLIC_KEY", "ADMIN_PASSWORD"},
		"oci-sync-builder": {"DATABASE_URL", "REGISTRY_USER", "REGISTRY_PASSWORD", "HPKE_PRIVATE_KEY"},
	}
	// The values name the same keys.
	prod := load(t, mustRead(t, "helm/examples/production.yaml"))
	for name, pod := range map[string]string{"oci-sync-api": "api", "oci-sync-builder": "builder"} {
		var keys []string
		for _, v := range prod.pods()[pod].Spec.Volumes {
			if v.Secret != nil && v.Secret.SecretName == name {
				for _, i := range v.Secret.Items {
					keys = append(keys, i.Key)
				}
			}
		}
		if slices.Sort(keys); !slices.Equal(keys, sorted(want[name])) {
			t.Errorf("%s: the values read %v, the examples make %v", name, keys, want[name])
		}
	}
	for file, provider := range map[string]string{"external-secrets-openbao.yaml": "vault", "external-secrets-secret-server.yaml": "secretserver", "external-secrets-dsv.yaml": "delinea"} {
		got := map[string][]string{}
		for _, doc := range bytes.Split([]byte(mustRead(t, "helm/examples/"+file)), []byte("\n---\n")) {
			var o struct {
				APIVersion, Kind string
				Metadata         struct{ Name, Namespace string }
				Spec             struct {
					Provider        map[string]any
					RefreshInterval string
					SecretStoreRef  struct{ Kind, Name string }
					Target          struct{ Name string }
					Data            []struct {
						SecretKey string
						RemoteRef struct{ Key, Property string }
					}
				}
			}
			if err := yaml.UnmarshalStrict(doc, &o); err != nil {
				t.Fatalf("%s: %v", file, err)
			}
			if o.APIVersion != "external-secrets.io/v1" || o.Metadata.Namespace != "oci-sync" {
				t.Errorf("%s: %s %s in %q", file, o.APIVersion, o.Kind, o.Metadata.Namespace)
			}
			switch o.Kind {
			case "SecretStore":
				if _, ok := o.Spec.Provider[provider]; !ok || len(o.Spec.Provider) != 1 {
					t.Errorf("%s: provider %v", file, o.Spec.Provider)
				}
			case "ExternalSecret":
				for _, d := range o.Spec.Data {
					if d.RemoteRef.Key == "" || d.RemoteRef.Property == "" || strings.Contains(d.RemoteRef.Key, " ") {
						t.Errorf("%s: %+v", file, d)
					}
					got[o.Spec.Target.Name] = append(got[o.Spec.Target.Name], d.SecretKey)
				}
			default:
				t.Errorf("%s: %s", file, o.Kind)
			}
		}
		for name, keys := range want {
			if !slices.Equal(sorted(got[name]), sorted(keys)) {
				t.Errorf("%s: %s has %v, not %v", file, name, got[name], keys)
			}
		}
		if len(got) != len(want) {
			t.Errorf("%s: %v", file, got)
		}
	}
}

// The Notation trust policy is what Platform → Signing and trust exports for the
// example chain.
func TestNotationTrustPolicy(t *testing.T) {
	chain := mustRead(t, "../examples/signing/example-chain.pem")
	text, err := signing.Export("notation", "registry.internal", []string{chain})
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, l := range strings.Split(text, "\n") {
		if !strings.HasPrefix(l, "#") {
			lines = append(lines, l)
		}
	}
	if got := mustRead(t, "verify/notation/trustpolicy.json"); got != strings.Join(lines, "\n") {
		t.Errorf("verify/notation/trustpolicy.json is not the export:\n%s", strings.Join(lines, "\n"))
	}
}

// What the documentation site refers to exists, as Hugo would find it: files
// shown or linked from the repository, files the site publishes, and pages and
// headings linked with relref. Hugo fails the build on the first two; this says
// so before a build, and checks the headings, which relref does not.
func TestDocsReferences(t *testing.T) {
	var site struct {
		Module struct {
			Mounts []struct{ Source, Target string }
		}
	}
	if err := yaml.Unmarshal([]byte(mustRead(t, "../docs/hugo.yaml")), &site); err != nil {
		t.Fatal(err)
	}
	// A path under target, such as assets/repo/deploy/x.yaml, as a path from
	// the repository's root, through the mount with the longest target that
	// holds it, or "" when none does.
	mounted := func(target, p string) string {
		src, longest := "", -1
		for _, m := range site.Module.Mounts {
			if rest, ok := strings.CutPrefix(path.Join(target, p), m.Target); ok && (rest == "" || rest[0] == '/') && len(m.Target) > longest {
				src, longest = path.Join("docs", m.Source)+rest, len(m.Target)
			}
		}
		return src
	}
	exists := func(p string, dir bool) bool {
		st, err := os.Stat("../" + p)
		return err == nil && st.IsDir() == dir
	}

	// Pages, by the path relref uses, and the anchors of their headings.
	anchors := map[string]map[string]bool{}
	heading := regexp.MustCompile("(?m)^#{1,6} +(.+?) *$")
	notAnchor := regexp.MustCompile(`[^\p{L}\p{N} _-]`)
	content := "../docs/content"
	pages := map[string]string{}
	err := filepath.WalkDir(content, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".md") {
			return err
		}
		rel := strings.TrimSuffix(filepath.ToSlash(strings.TrimPrefix(p, content)), ".md")
		rel = strings.TrimSuffix(strings.TrimSuffix(rel, "_index"), "/")
		if rel == "" {
			rel = "/"
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		// Headings outside code blocks.
		var prose strings.Builder
		in := false
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(strings.TrimSpace(l), "```") {
				in = !in
			} else if !in {
				prose.WriteString(l + "\n")
			}
		}
		a := map[string]bool{}
		for _, m := range heading.FindAllStringSubmatch(prose.String(), -1) {
			a[strings.ReplaceAll(notAnchor.ReplaceAllString(strings.ToLower(m[1]), ""), " ", "-")] = true
		}
		anchors[rel] = a
		pages[p] = string(b)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(pages) < 30 {
		t.Fatalf("%d pages", len(pages))
	}

	include := regexp.MustCompile(`\{\{< (include|repo-markdown|repo) (?:file=)?"([^"]+)"`)
	siteLink := regexp.MustCompile(`\{\{< site-link path="([^"]+)"`)
	relref := regexp.MustCompile(`\{\{< relref "([^"]+)" >\}\}`)
	for p, b := range pages {
		name := strings.TrimPrefix(filepath.ToSlash(p), "../")
		for _, m := range include.FindAllStringSubmatch(b, -1) {
			file, dir := strings.TrimSuffix(m[2], "/"), strings.HasSuffix(m[2], "/")
			if dir && m[1] != "repo" {
				t.Errorf("%s: %s %s: a directory", name, m[1], m[2])
			}
			if src := mounted("assets/repo", file); src == "" {
				t.Errorf("%s: %s %s: not mounted under assets/repo in docs/hugo.yaml", name, m[1], m[2])
			} else if !exists(file, dir) || !exists(src, dir) {
				t.Errorf("%s: %s %s: no such file", name, m[1], m[2])
			}
		}
		for _, m := range siteLink.FindAllStringSubmatch(b, -1) {
			if src := mounted("static", m[1]); src == "" || !exists(src, false) {
				t.Errorf("%s: site-link %s: the site does not publish it", name, m[1])
			}
		}
		// relref resolves a relative path from the page's own section.
		section := strings.TrimSuffix(strings.TrimPrefix(filepath.ToSlash(p), content), ".md")
		if strings.HasSuffix(section, "/_index") {
			section = strings.TrimSuffix(section, "/_index")
		} else {
			section = path.Dir(section)
		}
		for _, m := range relref.FindAllStringSubmatch(b, -1) {
			ref, anchor, _ := strings.Cut(m[1], "#")
			if !strings.HasPrefix(ref, "/") {
				ref = path.Join(section, ref)
			}
			ref = path.Clean(ref)
			a, ok := anchors[ref]
			switch {
			case !ok:
				t.Errorf("%s: relref %s: no page %s", name, m[1], ref)
			case anchor != "" && !a[anchor]:
				t.Errorf("%s: relref %s: %s has no heading #%s", name, m[1], ref, anchor)
			}
		}
	}
}

func mustRead(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
