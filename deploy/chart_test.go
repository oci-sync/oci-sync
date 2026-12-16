// SPDX-License-Identifier: Apache-2.0

// Package deploy holds the deployment files, and tests of them.
package deploy

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"ocisync/internal/config"

	"helm.sh/helm/v3/pkg/chart/loader"
	"helm.sh/helm/v3/pkg/chartutil"
	"helm.sh/helm/v3/pkg/engine"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"sigs.k8s.io/yaml"
)

const base = `
networkPolicy:
  postgres: {to: [{ipBlock: {cidr: 10.0.0.5/32}}], ports: [5432]}
  registry: {to: [{ipBlock: {cidr: 10.0.1.5/32}}], ports: [443]}
  proxy: {to: [{ipBlock: {cidr: 10.0.2.5/32}}], ports: [3128]}
  ldap: {to: [{ipBlock: {cidr: 10.0.3.5/32}}], ports: [636]}
  vault: {to: [{ipBlock: {cidr: 10.0.4.5/32}}], ports: [8200]}
  smtp: {to: [{ipBlock: {cidr: 10.0.5.5/32}}], ports: [587]}
`

// everything turns on whatever the chart has.
const everything = base + `
image: {digest: "sha256:` + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + `"}
imagePullSecrets: [{name: pull}]
secretsProvider: vault
vault: {addr: "https://vault.corp.example:8200", tokenPath: /vault/token}
proxy: {url: "http://proxy.corp.example:3128"}
ca: {configMap: corp-ca, registry: r.pem, proxy: p.pem, ldap: l.pem, vault: v.pem, signVault: v.pem, maven: m.pem, smtp: s.pem}
auth:
  admin: {username: breakglass}
  ldap: {enabled: true, url: "ldaps://ldap.corp.example", bindDN: "cn=svc", baseDN: "dc=corp"}
api:
  secretKeys: [DATABASE_URL, LDAP_BIND_PASSWORD, ADMIN_PASSWORD]
  trustedProxies: [10.1.0.0/16, 10.2.0.0/16]
  env: {TAG_TTL: 30m}
  extraEnv: [{name: HTTPS_PROXY, value: "http://proxy.corp.example:3128"}]
  ingress: {enabled: true, className: nginx, tlsSecret: public-tls, annotations: {nginx.ingress.kubernetes.io/backend-protocol: HTTPS}}
  serviceAccountAnnotations: {a: b}
  extraVolumes: [{name: vault, emptyDir: {}}]
  extraVolumeMounts: [{name: vault, mountPath: /vault}]
  nodeSelector: {zone: connected}
  tolerations: [{key: connected, operator: Exists}]
  affinity: {nodeAffinity: {requiredDuringSchedulingIgnoredDuringExecution: {nodeSelectorTerms: [{matchExpressions: [{key: a, operator: Exists}]}]}}}
builder:
  secretKeys: [DATABASE_URL, REGISTRY_USER, REGISTRY_PASSWORD, SMTP_PASSWORD]
  env: {MAX_IMAGE_GB: 40, WEBHOOKS_DIRECT: true, MAVEN_URLS: "https://nexus.corp.example/maven"}
  persistence: {storageClass: fast}
  sbomFormats: [cyclonedx, spdx]
signing:
  enabled: true
  keyFile: {secret: test-keys}
  vault: {addr: "https://vault.corp.example:8200", tokenPath: /vault/token}
  awsKms: true
  azure: true
  pkcs11: {enabled: true, image: "r/p11@sha256:b", module: /hsm/lib.so, pinSecret: pin, extraVolumes: [{name: hsm, emptyDir: {}}], extraVolumeMounts: [{name: hsm, mountPath: /hsm, readOnly: true}]}
  attestations: {formats: [notation, cosign], days: 7}
notifications:
  email: {enabled: true, host: smtp.corp.example, from: oci-sync@corp.example, user: u}
  webhook: {enabled: true}
podMonitor: {enabled: true, labels: {release: prometheus}}
prometheusRule: {enabled: true, labels: {release: prometheus}}
priorityClassName: high
malwareScan: {clamav: {address: "clamav.security:3310"}}
`

type release struct {
	t     *testing.T
	raw   string
	api   appsv1.Deployment
	bld   appsv1.StatefulSet
	clam  appsv1.StatefulSet // with malwareScan.clamav.deploy
	mig   batchv1.Job
	np    map[string]netv1.NetworkPolicy
	kinds map[string]int
}

func render(t *testing.T, values string) (string, error) {
	t.Helper()
	ch, err := loader.Load("helm/oci-sync")
	if err != nil {
		t.Fatal(err)
	}
	v, err := chartutil.ReadValues([]byte(values))
	if err != nil {
		t.Fatal(err)
	}
	vals, err := chartutil.ToRenderValues(ch, v, chartutil.ReleaseOptions{Name: "t", Namespace: "oci-sync", IsInstall: true}, chartutil.DefaultCapabilities)
	if err != nil {
		return "", err
	}
	files, err := engine.Render(ch, vals)
	var b strings.Builder
	for n, f := range files {
		if strings.HasSuffix(n, ".yaml") {
			b.WriteString("---\n" + f + "\n")
		}
	}
	return b.String(), err
}

var apiVersion = regexp.MustCompile(`(?m)^apiVersion:`)

// load decodes strictly: a misspelled or misplaced field is an error.
func load(t *testing.T, values string) *release {
	t.Helper()
	raw, err := render(t, values)
	if err != nil {
		t.Fatal(err)
	}
	r := &release{t: t, raw: raw, np: map[string]netv1.NetworkPolicy{}, kinds: map[string]int{}}
	for _, doc := range strings.Split(raw, "\n---") {
		if !apiVersion.MatchString(doc) {
			continue
		}
		var m struct {
			Kind     string
			Metadata struct{ Name string }
		}
		if err := yaml.Unmarshal([]byte(doc), &m); err != nil {
			t.Fatalf("%v\n%s", err, doc)
		}
		r.kinds[m.Kind]++
		var into any
		var np netv1.NetworkPolicy
		switch m.Kind {
		case "Deployment":
			into = &r.api
		case "StatefulSet":
			into = &r.bld
			if strings.HasSuffix(m.Metadata.Name, "-clamav") {
				into = &r.clam
			}
		case "Job":
			into = &r.mig
		case "NetworkPolicy":
			into = &np
		case "PersistentVolumeClaim":
			into = &corev1.PersistentVolumeClaim{}
		case "Service":
			into = &corev1.Service{}
		case "ServiceAccount":
			into = &corev1.ServiceAccount{}
		case "Ingress":
			into = &netv1.Ingress{}
		case "PodDisruptionBudget":
			into = &policyv1.PodDisruptionBudget{}
		case "PodMonitor", "PrometheusRule":
			continue
		default:
			t.Fatalf("unexpected %s", m.Kind)
		}
		if err := yaml.UnmarshalStrict([]byte(doc), into); err != nil {
			t.Errorf("%s: %v\n%s", m.Kind, err, doc)
		}
		if m.Kind == "NetworkPolicy" {
			r.np[np.Name] = np
		}
	}
	return r
}

func (r *release) pods() map[string]corev1.PodTemplateSpec {
	return map[string]corev1.PodTemplateSpec{"api": r.api.Spec.Template, "builder": r.bld.Spec.Template, "migrate": r.mig.Spec.Template}
}

// Nothing runs with more than it needs.
func TestPodsAreConfined(t *testing.T) {
	for name, values := range map[string]string{"minimal": base, "everything": everything} {
		r := load(t, values)
		for n, p := range r.pods() {
			s := p.Spec.SecurityContext
			if s == nil || s.RunAsNonRoot == nil || !*s.RunAsNonRoot || *s.RunAsUser == 0 || s.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault {
				t.Errorf("%s %s: %+v", name, n, s)
			}
			if p.Spec.AutomountServiceAccountToken == nil || *p.Spec.AutomountServiceAccountToken || p.Spec.HostNetwork || p.Spec.HostPID || p.Spec.HostIPC || p.Spec.ShareProcessNamespace != nil {
				t.Errorf("%s %s: has more than it needs", name, n)
			}
			for _, c := range append(p.Spec.InitContainers, p.Spec.Containers...) {
				x := c.SecurityContext
				if x == nil || *x.AllowPrivilegeEscalation || !*x.ReadOnlyRootFilesystem || !slices.Equal(x.Capabilities.Drop, []corev1.Capability{"ALL"}) || len(x.Capabilities.Add) > 0 || x.Privileged != nil {
					t.Errorf("%s %s/%s: %+v", name, n, c.Name, x)
				}
				if c.Resources.Limits.Memory().IsZero() || c.Resources.Requests.Cpu().IsZero() {
					t.Errorf("%s %s/%s: no limits", name, n, c.Name)
				}
				for _, m := range c.VolumeMounts {
					if strings.HasPrefix(m.MountPath, "/etc/oci-sync") && !m.ReadOnly {
						t.Errorf("%s %s: %s is writable", name, n, m.MountPath)
					}
					if !slices.ContainsFunc(p.Spec.Volumes, func(v corev1.Volume) bool { return v.Name == m.Name }) {
						t.Errorf("%s %s: there is no volume %s", name, n, m.Name)
					}
				}
			}
			for _, v := range p.Spec.Volumes {
				if v.HostPath != nil {
					t.Errorf("%s %s: mounts the host's %s", name, n, v.HostPath.Path)
				}
				if v.Secret != nil && (v.Secret.DefaultMode == nil || *v.Secret.DefaultMode != 0o440) {
					t.Errorf("%s %s: secret %s is readable by others", name, n, v.Name)
				}
			}
		}
		if *r.bld.Spec.Replicas != 1 {
			t.Errorf("%s: two builders would fight over the cache", name)
		}
	}
}

// Secrets are files. The API never gets what only the builder may have.
func TestSecrets(t *testing.T) {
	for name, values := range map[string]string{"minimal": base, "everything": everything} {
		r := load(t, values)
		if r.kinds["Secret"] != 0 {
			t.Error("the chart makes a Secret")
		}
		for n, p := range r.pods() {
			for _, c := range append(p.Spec.InitContainers, p.Spec.Containers...) {
				for _, e := range c.Env {
					if e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil || len(c.EnvFrom) > 0 {
						t.Errorf("%s %s: %s is a secret in the environment", name, n, e.Name)
					}
					if regexp.MustCompile(`(PASSWORD|PRIVATE|SECRET|DATABASE_URL)$`).MatchString(e.Name) {
						t.Errorf("%s %s: %s is not a file", name, n, e.Name)
					}
					if n == "api" && strings.Contains(e.Name, "PRIVATE_KEY") || n == "api" && strings.Contains(e.Name, "REGISTRY_PASSWORD") || n == "migrate" && !slices.Contains([]string{"OCISYNC_DATABASE_URL_FILE", "OCISYNC_CA_FILE", "OCISYNC_LOG_LEVEL"}, e.Name) {
						t.Errorf("%s: %s gets %s", name, n, e.Name)
					}
				}
			}
		}
		seen := map[string]string{}
		for n, p := range r.pods() {
			for _, v := range p.Spec.Volumes {
				if v.Name == "secret" {
					if o := seen[v.Secret.SecretName]; o != "" {
						t.Errorf("%s and %s share %s", n, o, v.Secret.SecretName)
					}
					seen[v.Secret.SecretName] = n
				}
			}
		}
	}
}

// Every variable the chart sets is one the program reads.
func TestEnvironment(t *testing.T) {
	known := map[string]bool{}
	for _, v := range config.Vars {
		known[v.Name] = true
	}
	r := load(t, everything)
	for n, p := range r.pods() {
		for _, c := range p.Spec.Containers {
			names := map[string]bool{}
			for _, e := range c.Env {
				k, ok := strings.CutPrefix(e.Name, "OCISYNC_")
				if !ok {
					continue
				}
				if !known[k] && !known[strings.TrimSuffix(k, "_FILE")] {
					t.Errorf("%s: nothing reads %s", n, e.Name)
				}
				if names[e.Name] {
					t.Errorf("%s: %s is set twice", n, e.Name)
				}
				names[e.Name] = true
			}
		}
	}
	env := func(p corev1.PodTemplateSpec) map[string]string {
		out := map[string]string{}
		for _, e := range p.Spec.Containers[0].Env {
			out[e.Name] = e.Value
		}
		return out
	}
	for k, v := range map[string]string{"OCISYNC_LDAP_ENABLED": "true", "OCISYNC_ADMIN_USERNAME": "breakglass", "OCISYNC_TRUSTED_PROXIES": "10.1.0.0/16,10.2.0.0/16", "OCISYNC_LDAP_CA_FILE": "/etc/oci-sync/ca/l.pem", "OCISYNC_TAG_TTL": "30m", "HTTPS_PROXY": "http://proxy.corp.example:3128", "OCISYNC_VAULT_TOKEN_PATH": "/vault/token", "OCISYNC_TLS_KEY": "/etc/oci-sync/tls/tls.key"} {
		if got := env(r.api.Spec.Template)[k]; got != v {
			t.Errorf("%s: %q", k, got)
		}
	}
	for k, v := range map[string]string{"OCISYNC_SMTP_PORT": "587", "OCISYNC_MAX_IMAGE_GB": "40", "OCISYNC_WEBHOOKS_DIRECT": "true", "OCISYNC_SIGN_AWS_KMS": "true", "OCISYNC_SIGN_PKCS11_SOCKET": "/run/oci-sync-p11/p11.sock", "OCISYNC_REGISTRY_CA_FILE": "/etc/oci-sync/ca/r.pem",
		"OCISYNC_ATTESTATION_FORMATS": "notation,cosign", "OCISYNC_ATTESTATION_DAYS": "7", "OCISYNC_SBOM_FORMATS": "cyclonedx,spdx",
		"OCISYNC_SIGNING_ENABLED": "true", "OCISYNC_SIGN_KEY_DIR": "/etc/oci-sync/signing", "OCISYNC_EMAIL_ENABLED": "true", "OCISYNC_WEBHOOKS_ENABLED": "true"} {
		if got := env(r.bld.Spec.Template)[k]; got != v {
			t.Errorf("%s: %q", k, got)
		}
	}
	// Without it nothing is set, not even empty, and every switch is off.
	min := load(t, base)
	for k := range env(min.bld.Spec.Template) {
		if strings.Contains(k, "SIGN_") || strings.Contains(k, "SMTP") || strings.Contains(k, "PROXY") || strings.Contains(k, "CA_FILE") {
			t.Errorf("%s is set without being asked for", k)
		}
	}
	for k := range env(min.api.Spec.Template) {
		if strings.HasPrefix(k, "OCISYNC_LDAP_") && k != "OCISYNC_LDAP_ENABLED" {
			t.Errorf("%s is set without being asked for", k)
		}
	}
	for k, v := range map[string]string{"OCISYNC_SIGNING_ENABLED": "false", "OCISYNC_EMAIL_ENABLED": "false", "OCISYNC_WEBHOOKS_ENABLED": "false"} {
		if got := env(min.bld.Spec.Template)[k]; got != v {
			t.Errorf("%s: %q", k, got)
		}
	}
	if got := env(min.api.Spec.Template); got["OCISYNC_LDAP_ENABLED"] != "false" || got["OCISYNC_ADMIN_USERNAME"] != "admin" {
		t.Errorf("api: %v", got)
	}
	if slices.ContainsFunc(min.bld.Spec.Template.Spec.Volumes, func(v corev1.Volume) bool { return v.Name == "signing-keys" }) ||
		!slices.ContainsFunc(r.bld.Spec.Template.Spec.Containers[0].VolumeMounts, func(m corev1.VolumeMount) bool { return m.Name == "signing-keys" && m.ReadOnly }) {
		t.Error("the key file Secret")
	}
	for n, p := range r.pods() { // the database may have a private CA as well
		if !slices.ContainsFunc(p.Spec.Containers[0].VolumeMounts, func(m corev1.VolumeMount) bool { return m.MountPath == "/etc/oci-sync/ca" }) {
			t.Errorf("%s has no CA certificates", n)
		}
	}
	if img := r.api.Spec.Template.Spec.Containers[0].Image; !strings.HasSuffix(img, "@sha256:"+strings.Repeat("a", 64)) {
		t.Error(img)
	}
	if got := r.mig.Spec.Template.Spec.Containers[0].Args; !slices.Equal(got, []string{"migrate", "oci_sync"}) {
		t.Error(got)
	}
}

// --- network policies, evaluated

type peer struct {
	ip     string
	ns     string
	labels map[string]string
}

func matches(p netv1.NetworkPolicyPeer, x peer) bool {
	if p.IPBlock != nil {
		a, err := netip.ParseAddr(x.ip)
		if err != nil || !netip.MustParsePrefix(p.IPBlock.CIDR).Contains(a) {
			return false
		}
		return !slices.ContainsFunc(p.IPBlock.Except, func(c string) bool { return netip.MustParsePrefix(c).Contains(a) })
	}
	if p.NamespaceSelector != nil && p.NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"] != x.ns {
		return false
	}
	if p.NamespaceSelector == nil && x.ns != "oci-sync" || p.PodSelector == nil && p.NamespaceSelector == nil {
		return false
	}
	if p.PodSelector != nil {
		for k, v := range p.PodSelector.MatchLabels {
			if x.labels[k] != v {
				return false
			}
		}
	}
	return true
}

func port(list []netv1.NetworkPolicyPort, n int, proto corev1.Protocol) bool {
	return slices.ContainsFunc(list, func(p netv1.NetworkPolicyPort) bool {
		return p.Port != nil && p.Port.IntValue() == n && *p.Protocol == proto
	})
}

func TestNetworkPolicies(t *testing.T) {
	check := func(r *release, name string, out bool, x peer, n int, proto corev1.Protocol) bool {
		t.Helper()
		np, ok := r.np["t-"+name]
		if !ok || len(np.Spec.PolicyTypes) != 2 {
			t.Fatalf("%s has no policy for both directions", name)
		}
		for k, v := range np.Spec.PodSelector.MatchLabels { // it must select the pods it is about
			if r.pods()[name].Labels[k] != v {
				t.Fatalf("the policy does not select the %s", name)
			}
		}
		if out {
			return slices.ContainsFunc(np.Spec.Egress, func(e netv1.NetworkPolicyEgressRule) bool {
				if len(e.To) == 0 || len(e.Ports) == 0 {
					t.Errorf("%s: a rule without limits", name)
				}
				return port(e.Ports, n, proto) && slices.ContainsFunc(e.To, func(p netv1.NetworkPolicyPeer) bool { return matches(p, x) })
			})
		}
		return slices.ContainsFunc(np.Spec.Ingress, func(e netv1.NetworkPolicyIngressRule) bool {
			if len(e.From) == 0 || len(e.Ports) == 0 {
				t.Errorf("%s: a rule without limits", name)
			}
			return port(e.Ports, n, proto) && slices.ContainsFunc(e.From, func(p netv1.NetworkPolicyPeer) bool { return matches(p, x) })
		})
	}
	dns := peer{ns: "kube-system", labels: map[string]string{"k8s-app": "kube-dns"}}
	to := map[string]peer{"postgres": {ip: "10.0.0.5"}, "registry": {ip: "10.0.1.5"}, "proxy": {ip: "10.0.2.5"}, "ldap": {ip: "10.0.3.5"}, "vault": {ip: "10.0.4.5"}, "smtp": {ip: "10.0.5.5"}, "internet": {ip: "8.8.8.8"}, "internet6": {ip: "2606:4700::1"},
		"metadata": {ip: "169.254.169.254"}, "private": {ip: "10.9.9.9"}, "private6": {ip: "fd00::1"}, "cgnat": {ip: "100.100.100.200"}, "loopback": {ip: "127.0.0.1"}}
	ports := map[string]int{"postgres": 5432, "registry": 443, "proxy": 3128, "ldap": 636, "vault": 8200, "smtp": 587}
	run := func(values string, allowed map[string][]string) {
		t.Helper()
		r := load(t, values)
		for name, list := range allowed {
			for dst, x := range to {
				n := ports[dst]
				if n == 0 {
					n = 443
				}
				if got := check(r, name, true, x, n, "TCP"); got != slices.Contains(list, dst) {
					t.Errorf("%s to %s: %v", name, dst, got)
				}
				if check(r, name, true, x, 22, "TCP") || check(r, name, true, x, 80, "TCP") || check(r, name, true, x, n, "UDP") {
					t.Errorf("%s to %s: another port is open", name, dst)
				}
			}
			if !check(r, name, true, dns, 53, "UDP") || !check(r, name, true, dns, 53, "TCP") || check(r, name, true, dns, 443, "TCP") || check(r, name, true, peer{ns: "kube-system", labels: map[string]string{"k8s-app": "other"}}, 53, "UDP") {
				t.Errorf("%s: DNS", name)
			}
			for other, p := range r.pods() { // the components never talk to each other
				x := peer{ns: "oci-sync", ip: "10.244.0.9", labels: p.Labels}
				for _, n := range []int{443, 8443, 9090, 5432} {
					if check(r, name, true, x, n, "TCP") || check(r, name, false, x, n, "TCP") {
						t.Errorf("%s and %s can talk on %d", name, other, n)
					}
				}
			}
			for _, c := range []struct {
				ns   string
				n    int
				want bool
			}{{"ingress-nginx", 8443, name == "api"}, {"ingress-nginx", 9090, false}, {"monitoring", 9090, name != "migrate"}, {"monitoring", 8443, false}, {"default", 8443, false}, {"default", 9090, false}} {
				if got := check(r, name, false, peer{ns: c.ns, ip: "10.244.0.1"}, c.n, "TCP"); got != c.want {
					t.Errorf("%s from %s on %d: %v", name, c.ns, c.n, got)
				}
			}
		}
	}
	run(base, map[string][]string{"api": {"postgres", "ldap"}, "builder": {"postgres", "registry", "proxy", "vault", "smtp"}, "migrate": {"postgres"}})
	run(strings.Replace(base, "networkPolicy:", "networkPolicy:\n  builderInternet: true", 1), map[string][]string{"api": {"postgres", "ldap"}, "migrate": {"postgres"}, "builder": {"postgres", "registry", "proxy", "vault", "smtp", "internet", "internet6"}})
	run(everything, map[string][]string{"api": {"postgres", "ldap", "vault"}})
	run(strings.Replace(base, "networkPolicy:", "secretsProvider: awskms\nkms: {keyId: k, region: eu-west-1}\nnetworkPolicy:", 1), map[string][]string{"api": {"postgres", "ldap", "proxy"}})
	// To Kubernetes, an empty list of destinations means all of them.
	run("networkPolicy:\n  postgres: {to: [{ipBlock: {cidr: 10.0.0.5/32}}]}\n  registry: {to: [{ipBlock: {cidr: 10.0.1.5/32}}]}\n", map[string][]string{"api": {"postgres"}, "builder": {"postgres", "registry"}, "migrate": {"postgres"}})
	if n := load(t, base+"  enabled: false\n").kinds["NetworkPolicy"]; n != 0 {
		t.Errorf("%d policies", n)
	}
}

// What cannot work must fail before it is installed.
func TestRefusedValues(t *testing.T) {
	for name, v := range map[string]string{
		"nothing":               "",
		"a typo":                base + "apii: {replicas: 2}",
		"a nested typo":         base + "api: {replica: 2}",
		"a password as a value": base + "auth: {ldap: {bindPassword: x}}",
		"proxy with a password": base + `proxy: {url: "http://u:p@proxy:3128"}`,
		"plain http vault":      base + "signing: {enabled: true, vault: {addr: 'http://vault', tokenPath: /t}}",
		"vault without token":   base + "signing: {enabled: true, vault: {addr: 'https://vault'}}",
		"signing without keys":  base + "signing: {enabled: true}",
		"keys without signing":  base + "signing: {vault: {addr: 'https://vault', tokenPath: /t}}",
		"key file without it":   base + "signing: {keyFile: {secret: k}}",
		"ldap without switch":   base + "auth: {ldap: {url: 'ldaps://l', bindDN: x, baseDN: x}}",
		"ldap without url":      base + "auth: {ldap: {enabled: true}}",
		"ldap without password": base + "auth: {ldap: {enabled: true, url: 'ldaps://l', bindDN: x, baseDN: x}}",
		"password without ldap": base + "api: {secretKeys: [DATABASE_URL, HPKE_PUBLIC_KEY, LDAP_BIND_PASSWORD]}",
		"smtp without switch":   base + "notifications: {email: {host: s, from: f}}",
		"smtp password":         base + "builder: {secretKeys: [DATABASE_URL, SMTP_PASSWORD]}",
		"oidc":                  base + "auth: {oidc: {enabled: true}}",
		"dependency-track":      base + "dependencyTrack: {enabled: true}",
		"the old ldap":          base + "ldap: {url: 'ldaps://l'}",
		"the old smtp":          base + "smtp: {host: s}",
		"provider":              base + "secretsProvider: plain",
		"vault provider":        base + "secretsProvider: vault",
		"kms provider":          base + "secretsProvider: awskms",
		"digest":                base + "image: {digest: 'sha256:abc'}",
		"ldap without bind":     base + "auth: {ldap: {enabled: true, url: 'ldaps://l', baseDN: x}}\napi: {secretKeys: [DATABASE_URL, LDAP_BIND_PASSWORD]}",
		"ldap filter":           base + "auth: {ldap: {userFilter: '(uid=x)'}}",
		"no replicas":           base + "api: {replicas: 0}",
		"ingress without tls":   base + "api: {ingress: {enabled: true}}",
		"pkcs11 without image":  base + "signing: {pkcs11: {enabled: true, module: /m, pinSecret: p}}",
		"pkcs11 without pin":    base + "signing: {pkcs11: {enabled: true, module: /m, image: i}}",
		"no attestation format": base + "signing: {attestations: {formats: []}}",
		"attestation format":    base + "signing: {attestations: {formats: [sigstore]}}",
		"attestation days":      base + "signing: {attestations: {days: 365}}",
		"spdx only":             base + "builder: {sbomFormats: [spdx]}",
		"sbom format":           base + "builder: {sbomFormats: [cyclonedx, swid]}",
		"smtp without sender":   base + "notifications: {email: {enabled: true, host: s}}",
		"role":                  base + "migrate: {appRole: 'x; DROP'}",
		"empty peer":            strings.Replace(base, "{ipBlock: {cidr: 10.0.1.5/32}}", "{}", 1),
		"no registry":           strings.Replace(base, "[{ipBlock: {cidr: 10.0.1.5/32}}]", "[]", 1),
		"secret key name":       base + "api: {secretKeys: ['a b']}",
		"trusted proxy":         base + "api: {trustedProxies: [10.0.0.1]}",
		"malware switch":        base + "malwareScan: {enabled: true}",
		"malware limit":         base + "malwareScan: {maxFileMB: 50}",
		"two clamds":            base + "malwareScan: {clamav: {deploy: true, address: 'clamav:3310'}}",
		"clamd without port":    base + "malwareScan: {clamav: {address: clamav}}",
		"too many at once":      base + "malwareScan: {concurrency: 65}",
		"mirror without scheme": base + "malwareScan: {clamav: {deploy: true, privateMirror: mirror.internal}}",
	} {
		if _, err := render(t, v); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestOptions(t *testing.T) {
	r, all := load(t, base), load(t, everything)
	for k, n := range map[string]int{"Deployment": 1, "StatefulSet": 1, "Job": 1, "NetworkPolicy": 3, "Service": 2, "ServiceAccount": 2, "PodDisruptionBudget": 1, "Ingress": 0, "PodMonitor": 0, "PrometheusRule": 0} {
		if r.kinds[k] != n {
			t.Errorf("%d %s", r.kinds[k], k)
		}
	}
	for _, k := range []string{"Ingress", "PodMonitor", "PrometheusRule"} {
		if all.kinds[k] != 1 {
			t.Errorf("%d %s", all.kinds[k], k)
		}
	}
	claim := func(r *release) string {
		for _, v := range r.bld.Spec.Template.Spec.Volumes {
			if v.PersistentVolumeClaim != nil {
				return v.PersistentVolumeClaim.ClaimName
			}
		}
		return ""
	}
	mine := load(t, base+"builder: {persistence: {existingClaim: mine}}")
	if r.kinds["PersistentVolumeClaim"] != 1 || claim(r) != "t-builder-data" || mine.kinds["PersistentVolumeClaim"] != 0 || claim(mine) != "mine" || len(r.bld.Spec.VolumeClaimTemplates) != 0 {
		t.Error("volume claims")
	}
	if load(t, base+"api: {replicas: 1}").kinds["PodDisruptionBudget"] != 0 {
		t.Error("a budget that would block every drain")
	}
	if load(t, base+"migrate: {enabled: false}").kinds["Job"] != 0 {
		t.Error("migrate")
	}
	side := all.bld.Spec.Template.Spec.InitContainers
	if len(side) != 1 || side[0].RestartPolicy == nil || *side[0].RestartPolicy != corev1.ContainerRestartPolicyAlways || len(r.bld.Spec.Template.Spec.InitContainers) != 0 {
		t.Errorf("%+v", side)
	}
	// The alerts arrive as they are, templates of their own included.
	alerts, _ := os.ReadFile("helm/oci-sync/files/alerts.yaml")
	var a, b map[string]any
	_ = yaml.Unmarshal(alerts, &a)
	for _, d := range strings.Split(all.raw, "\n---") {
		if strings.Contains(d, "kind: PrometheusRule") {
			if err := yaml.Unmarshal([]byte(d), &b); err != nil {
				t.Fatal(err)
			}
		}
	}
	x, _ := yaml.Marshal(a)
	y, _ := yaml.Marshal(b["spec"])
	if !bytes.Equal(x, y) {
		t.Errorf("%s", y)
	}
	for _, rel := range []*release{r, all} { // selectors select their own pods, and only those
		for n, p := range rel.pods() {
			for m, q := range rel.pods() {
				sel := map[string]map[string]string{"api": rel.api.Spec.Selector.MatchLabels, "builder": rel.bld.Spec.Selector.MatchLabels}[n]
				if sel == nil {
					continue
				}
				hit := true
				for k, v := range sel {
					hit = hit && q.Labels[k] == v
				}
				if hit != (n == m) {
					t.Errorf("%s selects %s: %v", n, m, hit)
				}
			}
			_ = p
		}
	}
}

// ca.roots reaches every pod and the migration Job, from the CA ConfigMap.
func TestEnterpriseCA(t *testing.T) {
	envOf := func(c corev1.Container) map[string]string {
		out := map[string]string{}
		for _, e := range c.Env {
			out[e.Name] = e.Value
		}
		return out
	}
	off := load(t, base)
	for _, c := range []corev1.Container{off.api.Spec.Template.Spec.Containers[0], off.bld.Spec.Template.Spec.Containers[0], off.mig.Spec.Template.Spec.Containers[0]} {
		if _, ok := envOf(c)["OCISYNC_CA_FILE"]; ok {
			t.Errorf("%s: OCISYNC_CA_FILE without ca.roots", c.Name)
		}
	}
	r := load(t, base+`ca: {configMap: corp-ca, roots: root.pem, ldap: ldap.pem}`)
	for _, spec := range []corev1.PodSpec{r.api.Spec.Template.Spec, r.bld.Spec.Template.Spec, r.mig.Spec.Template.Spec} {
		c := spec.Containers[0]
		if got := envOf(c)["OCISYNC_CA_FILE"]; got != "/etc/oci-sync/ca/root.pem" {
			t.Errorf("%s: OCISYNC_CA_FILE=%q", c.Name, got)
		}
		if !slices.ContainsFunc(c.VolumeMounts, func(m corev1.VolumeMount) bool { return m.Name == "ca" && m.MountPath == "/etc/oci-sync/ca" }) ||
			!slices.ContainsFunc(spec.Volumes, func(v corev1.Volume) bool { return v.ConfigMap != nil && v.ConfigMap.Name == "corp-ca" }) {
			t.Errorf("%s: the CA ConfigMap is not mounted", c.Name)
		}
	}
	if envOf(r.api.Spec.Template.Spec.Containers[0])["OCISYNC_LDAP_CA_FILE"] != "" {
		t.Error("LDAP's own CA without auth.ldap.enabled")
	}
}

// logLevel reaches every container that runs OCI Sync, and a role's env
// overrides it for that role.
func TestLogLevel(t *testing.T) {
	level := func(c corev1.Container) string {
		for _, e := range c.Env {
			if e.Name == "OCISYNC_LOG_LEVEL" {
				return e.Value
			}
		}
		return ""
	}
	containers := func(r *release) []corev1.Container {
		return append([]corev1.Container{r.api.Spec.Template.Spec.Containers[0], r.mig.Spec.Template.Spec.Containers[0]},
			append(r.bld.Spec.Template.Spec.InitContainers, r.bld.Spec.Template.Spec.Containers...)...)
	}
	def := load(t, everything)
	if len(def.bld.Spec.Template.Spec.InitContainers) != 1 {
		t.Fatal("no PKCS#11 sidecar")
	}
	for _, c := range containers(def) {
		if got := level(c); got != "info" {
			t.Errorf("%s: OCISYNC_LOG_LEVEL=%q", c.Name, got)
		}
	}
	for _, c := range containers(load(t, everything+"logLevel: warn\n")) {
		if got := level(c); got != "warn" {
			t.Errorf("%s: OCISYNC_LOG_LEVEL=%q", c.Name, got)
		}
	}
	r := load(t, base+"logLevel: warn\nbuilder: {env: {LOG_LEVEL: debug}}\n")
	if a, b := level(r.api.Spec.Template.Spec.Containers[0]), level(r.bld.Spec.Template.Spec.Containers[0]); a != "warn" || b != "debug" {
		t.Errorf("api %q, builder %q", a, b)
	}
	if _, err := render(t, base+"logLevel: verbose\n"); err == nil {
		t.Error("logLevel: verbose rendered")
	}
}

// The Helm installation page creates the Secrets the chart expects, and shows
// the values that TestHelmExamples renders.
func TestHelmGuide(t *testing.T) {
	page, err := os.ReadFile("../docs/content/getting-started/helm.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`include file="deploy/helm/examples/production.yaml"`, `include file="deploy/helm/oci-sync/values-minimal.yaml"`,
		"oci-sync-migrate --from-literal=DATABASE_URL", "oci-sync-api --from-literal=DATABASE_URL", "--from-literal=LDAP_BIND_PASSWORD=", "--from-literal=HPKE_PUBLIC_KEY=",
		"oci-sync-builder --from-literal=DATABASE_URL", "--from-literal=REGISTRY_USER=", "--from-literal=REGISTRY_PASSWORD=", "--from-literal=HPKE_PRIVATE_KEY="} {
		if !strings.Contains(string(page), s) {
			t.Errorf("the Helm installation page lacks %s", s)
		}
	}
}

// The chart's README shows the least it needs: that works.
func TestChartReadme(t *testing.T) {
	readme, err := os.ReadFile("helm/oci-sync/README.md")
	if err != nil {
		t.Fatal(err)
	}
	blocks := regexp.MustCompile("(?s)```yaml\n(.*?)```").FindAllStringSubmatch(string(readme), -1)
	if len(blocks) != 1 {
		t.Fatalf("%d examples", len(blocks))
	}
	r := load(t, blocks[0][1])
	if len(r.np) != 3 || r.api.Spec.Template.Spec.Containers[0].Image == "" {
		t.Errorf("%d policies", len(r.np))
	}
}

// Every link inside the documentation leads somewhere, anchors included.
func TestLinks(t *testing.T) {
	anchors := func(p string) map[string]bool {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, m := range regexp.MustCompile("(?m)^#+ (.+)$").FindAllStringSubmatch(string(b), -1) {
			a := regexp.MustCompile(`[^a-z0-9 -]`).ReplaceAllString(strings.ToLower(m[1]), "")
			out["#"+strings.ReplaceAll(a, " ", "-")] = true
		}
		return out
	}
	for _, p := range []string{"../README.md", "../SECURITY.md", "../CONTRIBUTING.md", "../examples/README.md", "../docs/design.md", "compose/README.md", "helm/oci-sync/README.md"} {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(`\]\(([^)]+)\)`).FindAllStringSubmatch(string(b), -1) {
			l := m[1]
			if strings.HasPrefix(l, "http") {
				continue
			}
			file, anchor, _ := strings.Cut(l, "#")
			target := p
			if file != "" {
				target = p[:strings.LastIndex(p, "/")+1] + file
				if _, err := os.Stat(target); err != nil {
					t.Errorf("%s: %s", p, l)
					continue
				}
			}
			if anchor != "" && (!strings.HasSuffix(target, ".md") || !anchors(target)["#"+anchor]) {
				t.Errorf("%s: %s", p, l)
			}
		}
	}
}

// Malware scanning: off by default, with nothing that would reach a clamd; on,
// with a clamd of one's own or one that the chart runs, which only the builder
// may reach.
func TestMalwareScan(t *testing.T) {
	env := func(r *release) map[string]string {
		out := map[string]string{}
		for _, e := range r.bld.Spec.Template.Spec.Containers[0].Env {
			out[e.Name] = e.Value
		}
		return out
	}
	off := load(t, base)
	if e := env(off); e["OCISYNC_CLAMD_ADDRESS"] != "" || e["OCISYNC_MALWARE_CONCURRENCY"] != "" || off.kinds["StatefulSet"] != 1 {
		t.Errorf("off: %v", e)
	}
	own := load(t, base+`  clamd: {to: [{ipBlock: {cidr: 10.0.6.5/32}}], ports: [3310]}
malwareScan: {clamav: {address: "clamav.security:3310"}}`)
	if e := env(own); e["OCISYNC_CLAMD_ADDRESS"] != "clamav.security:3310" || e["OCISYNC_MALWARE_CONCURRENCY"] != "4" || e["OCISYNC_MALWARE_ENABLED"] != "" {
		t.Errorf("own: %v", e)
	}
	if !strings.Contains(fmt.Sprint(own.np["t-builder"].Spec.Egress), "10.0.6.5/32") || own.kinds["StatefulSet"] != 1 {
		t.Errorf("own: %+v", own.np)
	}

	r := load(t, base+`proxy: {url: "http://proxy.corp.example:3128"}
malwareScan: {concurrency: 2, clamav: {deploy: true, persistence: {storageClass: fast}}}`)
	if r.kinds["StatefulSet"] != 2 || r.clam.Name == "" {
		t.Fatalf("%v", r.kinds)
	}
	if e := env(r); !strings.HasSuffix(e["OCISYNC_CLAMD_ADDRESS"], "-clamav:3310") || e["OCISYNC_MALWARE_CONCURRENCY"] != "2" {
		t.Errorf("deployed: %v", e)
	}
	c := r.clam.Spec.Template.Spec.Containers[0]
	cenv := map[string]string{}
	for _, e := range c.Env {
		cenv[e.Name] = e.Value
	}
	if cenv["CLAMD_CONF_StreamMaxLength"] != "100M" || cenv["FRESHCLAM_CONF_HTTPProxyServer"] != "proxy.corp.example" || cenv["FRESHCLAM_CONF_HTTPProxyPort"] != "3128" {
		t.Errorf("%v", cenv)
	}
	if c.Resources.Limits.Memory().Cmp(resource.MustParse("2Gi")) < 0 || c.StartupProbe == nil || *c.SecurityContext.AllowPrivilegeEscalation ||
		!slices.Equal(c.SecurityContext.Capabilities.Drop, []corev1.Capability{"ALL"}) || r.clam.Spec.Template.Spec.AutomountServiceAccountToken == nil {
		t.Errorf("%+v %+v", c.Resources, c.SecurityContext)
	}
	if v := r.clam.Spec.VolumeClaimTemplates; len(v) != 1 || v[0].Spec.StorageClassName == nil || *v[0].Spec.StorageClassName != "fast" || c.VolumeMounts[0].MountPath != "/var/lib/clamav" {
		t.Errorf("%+v", v)
	}
	np, ok := r.np["t-clamav"]
	if !ok || len(np.Spec.Ingress) != 1 || np.Spec.Ingress[0].From[0].PodSelector.MatchLabels["app.kubernetes.io/component"] != "builder" {
		t.Errorf("%+v", np.Spec.Ingress)
	}
	if !strings.Contains(fmt.Sprint(np.Spec.Egress), "10.0.2.5/32") {
		t.Errorf("freshclam cannot reach the proxy: %+v", np.Spec.Egress)
	}
	if !strings.Contains(fmt.Sprint(r.np["t-builder"].Spec.Egress), "clamav") {
		t.Errorf("the builder cannot reach clamd: %+v", r.np["t-builder"].Spec.Egress)
	}
	mirror := load(t, base+`malwareScan: {clamav: {deploy: true, privateMirror: "https://clamav-mirror.internal"}}`)
	for _, e := range mirror.clam.Spec.Template.Spec.Containers[0].Env {
		if e.Name == "FRESHCLAM_CONF_HTTPProxyServer" || e.Name == "FRESHCLAM_CONF_PrivateMirror" && e.Value != "https://clamav-mirror.internal" {
			t.Errorf("%+v", e)
		}
	}
}
