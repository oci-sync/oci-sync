// SPDX-License-Identifier: Apache-2.0

package deploy

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"
)

type quickstart struct {
	secrets  map[string]corev1.Secret
	ca       corev1.ConfigMap
	deploys  map[string]appsv1.Deployment
	services map[string]corev1.Service
}

// quickstartRender runs ./quickstart.sh render in a copy, with a tool that needs
// no Docker, and decodes what it wrote and services.yaml strictly.
func quickstartRender(t *testing.T) quickstart {
	t.Helper()
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("no openssl")
	}
	dir := t.TempDir()
	for _, f := range []string{"quickstart.sh", "services.yaml"} {
		b, err := os.ReadFile(filepath.Join("helm/quickstart", f))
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
	cmd := exec.Command("sh", "quickstart.sh", "render")
	cmd.Dir, cmd.Env = dir, append(os.Environ(), "TOOL="+tool)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("quickstart.sh render: %v\n%s", err, out)
	}
	q := quickstart{secrets: map[string]corev1.Secret{}, deploys: map[string]appsv1.Deployment{}, services: map[string]corev1.Service{}}
	for _, f := range []string{filepath.Join(dir, "state", "secrets.yaml"), filepath.Join(dir, "services.yaml")} {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, doc := range strings.Split(string(raw), "\n---") {
			if !apiVersion.MatchString(doc) {
				continue
			}
			var m metav1.TypeMeta
			if err := yaml.Unmarshal([]byte(doc), &m); err != nil {
				t.Fatalf("%v\n%s", err, doc)
			}
			var err error
			switch m.Kind {
			case "Secret":
				var s corev1.Secret
				err = yaml.UnmarshalStrict([]byte(doc), &s)
				q.secrets[s.Name] = s
			case "ConfigMap":
				err = yaml.UnmarshalStrict([]byte(doc), &q.ca)
			case "Deployment":
				var d appsv1.Deployment
				err = yaml.UnmarshalStrict([]byte(doc), &d)
				q.deploys[d.Name] = d
			case "Service":
				var s corev1.Service
				err = yaml.UnmarshalStrict([]byte(doc), &s)
				q.services[s.Name] = s
			default:
				t.Fatalf("%s: unexpected %s", f, m.Kind)
			}
			if err != nil {
				t.Errorf("%s: %v\n%s", m.Kind, err, doc)
			}
		}
	}
	return q
}

// The quickstart's services pass the restricted Pod Security standard, the chart
// installs with the minimal values, and each finds what it reads where it looks.
func TestQuickstart(t *testing.T) {
	q := quickstartRender(t)
	values, err := os.ReadFile("helm/oci-sync/values-minimal.yaml")
	if err != nil {
		t.Fatal(err)
	}
	r := load(t, string(values))

	for n, d := range q.deploys {
		p := d.Spec.Template.Spec
		if sc := p.SecurityContext; sc == nil || sc.RunAsNonRoot == nil || !*sc.RunAsNonRoot || sc.SeccompProfile == nil || sc.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault {
			t.Errorf("%s: pod %+v", n, sc)
		}
		for _, c := range p.Containers {
			sc := c.SecurityContext
			if sc == nil || sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation || sc.Capabilities == nil || !slices.Equal(sc.Capabilities.Drop, []corev1.Capability{"ALL"}) || !strings.Contains(c.Image, "@sha256:") {
				t.Errorf("%s/%s: %+v, %s", n, c.Name, sc, c.Image)
			}
		}
		for _, v := range p.Volumes {
			if v.Secret == nil {
				continue
			}
			s, ok := q.secrets[v.Secret.SecretName]
			if !ok {
				t.Errorf("%s needs the Secret %s", n, v.Secret.SecretName)
			}
			for _, it := range v.Secret.Items {
				if len(s.Data[it.Key]) == 0 {
					t.Errorf("%s needs %s in %s", n, it.Key, s.Name)
				}
			}
		}
	}
	// The Secrets the chart expects, with the keys it reads.
	for _, p := range r.pods() {
		for _, v := range p.Spec.Volumes {
			if v.Secret == nil || v.Name == "pin" {
				continue
			}
			s, ok := q.secrets[v.Secret.SecretName]
			if !ok {
				t.Errorf("the chart needs the Secret %s", v.Secret.SecretName)
			}
			for _, it := range v.Secret.Items {
				if len(s.Data[it.Key]) == 0 {
					t.Errorf("the chart needs %s in %s", it.Key, s.Name)
				}
			}
		}
	}
	if q.secrets["oci-sync-tls"].Type != corev1.SecretTypeTLS || q.ca.Name != "quickstart-ca" || !strings.Contains(q.ca.Data["ca.pem"], "BEGIN CERTIFICATE") {
		t.Errorf("TLS %s, CA %s", q.secrets["oci-sync-tls"].Type, q.ca.Name)
	}
	// Its policies let OCI Sync reach the services, by their labels and ports.
	if len(q.deploys) != 2 {
		t.Errorf("%d services besides OCI Sync", len(q.deploys))
	}
	for peer, svc := range map[string]string{"quickstart-postgres": "postgres", "quickstart-zot": "zot"} {
		d, s := q.deploys[peer], q.services[svc]
		if d.Spec.Template.Labels["app.kubernetes.io/name"] != peer || s.Spec.Selector["app.kubernetes.io/name"] != peer {
			t.Errorf("%s: labels %v, service selects %v", peer, d.Spec.Template.Labels, s.Spec.Selector)
		}
		found := false
		for _, np := range r.np {
			for _, e := range np.Spec.Egress {
				for _, to := range e.To {
					if to.PodSelector != nil && to.PodSelector.MatchLabels["app.kubernetes.io/name"] == peer && len(e.Ports) == 1 && e.Ports[0].Port.IntValue() == int(s.Spec.Ports[0].Port) {
						found = true
					}
				}
			}
		}
		if !found {
			t.Errorf("no policy lets OCI Sync reach %s on %d", peer, s.Spec.Ports[0].Port)
		}
	}
	// Certificates name the hosts that the values use.
	env := map[string]string{}
	for _, p := range r.pods() {
		for _, e := range p.Spec.Containers[0].Env {
			env[e.Name] = e.Value
		}
	}
	for sec, host := range map[string]string{"quickstart-zot": strings.Split(env["OCISYNC_REGISTRY_HOST"], ":")[0], "oci-sync-tls": "localhost"} {
		blk, _ := pem.Decode(q.secrets[sec].Data["tls.crt"])
		if blk == nil {
			t.Fatalf("%s has no certificate", sec)
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil || c.VerifyHostname(host) != nil {
			t.Errorf("%s does not name %s: %v", sec, host, err)
		}
	}
	if env["OCISYNC_REGISTRY_HOST"] != "zot.oci-sync.svc:5000" || len(q.secrets["oci-sync-api"].Data["ADMIN_PASSWORD"]) < 16 {
		t.Errorf("%v", env)
	}
	// Every switch is off, and nothing outside is configured.
	for k, v := range map[string]string{"OCISYNC_SIGNING_ENABLED": "false", "OCISYNC_LDAP_ENABLED": "false", "OCISYNC_EMAIL_ENABLED": "false", "OCISYNC_WEBHOOKS_ENABLED": "false", "OCISYNC_ADMIN_USERNAME": "admin"} {
		if env[k] != v {
			t.Errorf("%s=%q, want %q", k, env[k], v)
		}
	}
	for k := range env {
		if strings.Contains(k, "LDAP_URL") || strings.Contains(k, "SMTP") || strings.Contains(k, "SIGN_") || strings.Contains(k, "VAULT") {
			t.Errorf("%s is set", k)
		}
	}
	var zot map[string]any
	if err := json.Unmarshal(q.secrets["quickstart-zot"].Data["zot.json"], &zot); err != nil {
		t.Errorf("zot.json: %v", err)
	}
	if u := string(q.secrets["oci-sync-builder"].Data["DATABASE_URL"]); !strings.HasPrefix(u, "postgres://oci_sync:") || !strings.Contains(u, "@postgres.oci-sync.svc:5432/ocisync") ||
		!strings.Contains(string(q.secrets["quickstart-postgres"].Data["role.sql"]), "CREATE ROLE oci_sync LOGIN") {
		t.Errorf("database: %s", u)
	}
}
