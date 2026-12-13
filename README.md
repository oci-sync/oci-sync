# OCI Sync

OCI Sync is a layer **in front of your registry**. It brings container images and
Helm charts from outside into the registry you already run, whether Harbor, Zot,
Distribution, GitLab, Quay, ECR, ACR or Google Artifact Registry, without replacing it
and without migrating anything. Nothing gets there unless it was scanned completely, every Critical and
High finding was accepted by a risk manager, and it was signed with your key
([signing is a switch](#without-signing)). Each image carries a
[signed attestation](#admission-attestations) of that decision, which clusters can
require. The digest stays what it is upstream.

```
upstream registries ──pull──▶ builder: scan ▶ gate ▶ sign ──push──▶ registry.internal
                                 │
     people ──HTTPS──▶ api ── PostgreSQL
```

* **Contents**: [Try OCI Sync in 5 minutes](#try-oci-sync-in-5-minutes) · [Requirements](#requirements) · [Install](#install) ·
  [Configuration](#configuration) · [Firewall allowlist](#firewall-allowlist) ·
  [Key rotation](#key-rotation) · [Cache settings](#cache-settings) ·
  [Vulnerability databases](#vulnerability-databases) · [People and roles](#people-and-roles) ·
  [Cluster admission](#cluster-admission) · [Monitoring](#monitoring) ·
  [Backup, upgrade, recovery](#backup-upgrade-recovery) · [Troubleshooting](#troubleshooting) ·
  [Development](#development)
* **Why it works this way**: [docs/design.md](docs/design.md)
* **Ready-made rules and policies**: [examples/](examples/)

## Try OCI Sync in 5 minutes

The minimal setup: OCI Sync, PostgreSQL and a [Zot](https://zotregistry.dev) registry
as the internal one, nothing else. It needs Docker with Compose v2.

```sh
git clone https://github.com/oci-sync/oci-sync && cd oci-sync/deploy/compose
docker compose up -d                     # builds the image the first time
docker compose logs api | grep password  # the administrator's password, shown once
```

Sign in at https://localhost:8443 as `admin`. Then add `docker.io` under Platform →
Source registries, create a project, allow the registry in its settings, and create a
sync rule, for example `library/alpine` with tags `^3\.20$`. The first scan waits for
about 4 GB of vulnerability databases. What passes the gate is pushed to the Zot at
`localhost:5000`, with its SBOM, VEX and admission attestation.

This is **evaluation mode**: every service outside is switched off. Nothing is signed,
so a cluster cannot verify what was admitted, and the interface says so on every page;
the administrator is the only account, and decides alone. Each switch, and what it
needs, is in [Switches](#switches). Signing can be turned on later without a migration:
a backfill signs what was admitted meanwhile, as
[deploy/compose](deploy/compose/README.md#try-it) shows with a key file for testing.

**Next**, a production setup: [Install](#install) on Kubernetes with the chart, or the
[Compose production baseline](deploy/compose/README.md#in-production) on one Docker
host. On a test cluster, `deploy/helm/quickstart/quickstart.sh up` is the same minimal
setup with [the chart](deploy/helm/oci-sync/README.md) and its
[values-minimal.yaml](deploy/helm/oci-sync/values-minimal.yaml). For development, with an
upstream registry, a directory, a mailbox and OpenBao: `deploy/compose/dev.sh up`.

## Requirements

| What | Details |
|---|---|
| Kubernetes | 1.30 or newer, with a network plugin that enforces NetworkPolicy. Linux 6.7 or newer on the builder's node confines the scanners' network as well; from 5.13, only their files. The container runtime's default seccomp profile must allow Landlock (containerd and CRI-O do). |
| PostgreSQL | 17; older ones are not tested. Two roles: an owner that migrates, and a service role without rights to alter tables or the audit log. |
| Internal registry | Any registry that implements the OCI Distribution spec and keeps Docker-format manifests. The end-to-end tests run against Zot 2.1+ (with `"http": {"compat": ["docker2s2"]}`) and Distribution 3. OCI Sync uses only the standard API, never a product's own. With the OCI Referrers API (Harbor 2.11+, Zot), SBOMs, reports and signatures are listed by the registry. Without it (Distribution), they are listed in the `sha256-<digest>` tag that OCI 1.1 defines: then tag immutability must exempt `sha256-*`, and nothing else should write to these tags ([why](docs/design.md#4-assumptions)). One account that can push: a user and password, a token, or the builder's own AWS or Google identity (`OCISYNC_REGISTRY_AUTH`). Create one repository namespace per OCI Sync project and `oci-sync-db` where the registry needs them (a Harbor project, a GitLab group, ECR repositories). |
| Key service | Vault or OpenBao transit, AWS KMS, Azure Key Vault, or a PKCS#11 HSM. Keys never leave it. Not needed [without signing](#without-signing). A key file is for testing only. |
| Builder | One pod. 8 GB of memory requested, 24 GB allowed, and a volume of 620 GB with the default settings. |

## Install

On Kubernetes, with the chart. On one Docker host, see the
[Compose production baseline](deploy/compose/README.md#in-production) instead.

**1. Database.** As a superuser:

```sql
CREATE ROLE oci_sync_owner LOGIN PASSWORD '...';
CREATE ROLE oci_sync LOGIN PASSWORD '...';
CREATE DATABASE ocisync OWNER oci_sync_owner;
```

**2. Image.** Each release publishes `ghcr.io/oci-sync/oci-sync:<version>` (amd64 and
arm64) and the chart, `oci://ghcr.io/oci-sync/charts/oci-sync`. The packaged chart already
pins the image's digest. To use your own registry, copy the image there and set its
repository and digest below. Every commit on `main` also publishes
`ghcr.io/oci-sync/oci-sync:main` and `:sha-<commit>`, to try changes before a release. They
have no chart, are not rescanned, and are deleted after 30 days.

Images and charts are signed with cosign keyless, by the release workflow. To verify
a release, the image and then the chart:

<!-- verify-release: run by .github/workflows/release.yml, the same in README.md and SECURITY.md -->
```sh
cosign verify ghcr.io/oci-sync/oci-sync:X.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/oci-sync/oci-sync/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$'
cosign verify ghcr.io/oci-sync/charts/oci-sync:X.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/oci-sync/oci-sync/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$'
```

[SECURITY.md](SECURITY.md#verifying-a-release) explains what this checks, and how to
verify in the cluster with the Kyverno policy in [deploy/verify/](deploy/verify/kyverno).

**3. Secrets.** Registry credentials are encrypted before they are stored. With the
default provider, only the builder can decrypt them: the API gets the public half.

```sh
oci-sync keygen > keys     # prints both halves; keep the private one in your vault
kubectl create namespace oci-sync
kubectl label namespace oci-sync pod-security.kubernetes.io/enforce=restricted
DB='db.internal:5432/ocisync?sslmode=verify-full&sslrootcert=/etc/oci-sync/ca/db.pem'
kubectl -n oci-sync create secret generic oci-sync-migrate --from-literal=DATABASE_URL="postgres://oci_sync_owner:...@$DB"
kubectl -n oci-sync create secret generic oci-sync-api --from-literal=DATABASE_URL="postgres://oci_sync:...@$DB" \
  --from-literal=LDAP_BIND_PASSWORD=... --from-literal=HPKE_PUBLIC_KEY=... --from-literal=ADMIN_PASSWORD="$(cat password-file)"
kubectl -n oci-sync create secret generic oci-sync-builder --from-literal=DATABASE_URL="postgres://oci_sync:...@$DB" \
  --from-literal=REGISTRY_USER=... --from-literal=REGISTRY_PASSWORD=... --from-literal=HPKE_PRIVATE_KEY=...
kubectl -n oci-sync create secret tls oci-sync-tls --cert=tls.crt --key=tls.key
kubectl -n oci-sync create configmap corp-ca --from-file=db.pem --from-file=registry.pem --from-file=ldap.pem --from-file=vault.pem
```

**4. Values.** Every setting is explained in
[values.yaml](deploy/helm/oci-sync/values.yaml). A typo is an error, not ignored.

```yaml
image: {repository: registry.internal/platform/oci-sync, digest: "sha256:..."} # only for a copy of the image
registryHost: registry.internal
proxy: {url: "http://proxy.corp.example:3128"}
ca: {configMap: corp-ca, registry: registry.pem, ldap: ldap.pem, signVault: vault.pem}
auth:
  admin: {username: breakglass} # the local account, for when the directory fails
  ldap:
    enabled: true
    url: ldaps://ldap.corp.example
    bindDN: cn=oci-sync,ou=services,dc=corp,dc=example
    baseDN: ou=people,dc=corp,dc=example
api: {secretKeys: [DATABASE_URL, LDAP_BIND_PASSWORD, HPKE_PUBLIC_KEY, ADMIN_PASSWORD]}
signing:
  enabled: true
  vault: {addr: "https://vault.corp.example:8200", tokenPath: /vault/secrets/token}
builder: # whatever keeps the token fresh, such as the Vault agent
  extraVolumes: [{name: vault-token, csi: {driver: secrets-store.csi.k8s.io, readOnly: true, volumeAttributes: {secretProviderClass: oci-sync}}}]
  extraVolumeMounts: [{name: vault-token, mountPath: /vault/secrets, readOnly: true}]
networkPolicy: # these and nothing else
  postgres: {to: [{ipBlock: {cidr: 10.0.0.5/32}}], ports: [5432]}
  registry: {to: [{ipBlock: {cidr: 10.0.1.5/32}}], ports: [443]}
  proxy: {to: [{ipBlock: {cidr: 10.0.2.5/32}}], ports: [3128]}
  ldap: {to: [{ipBlock: {cidr: 10.0.3.5/32}}], ports: [636]}
  vault: {to: [{ipBlock: {cidr: 10.0.4.5/32}}], ports: [8200]}
podMonitor: {enabled: true}
prometheusRule: {enabled: true}
```

```sh
helm install oci-sync oci://ghcr.io/oci-sync/charts/oci-sync --version <version> -n oci-sync -f values.yaml
```

From a checkout instead: `helm install oci-sync deploy/helm/oci-sync ...`.

Migrations run first, as a job. If the namespace already denies all traffic, let that
job reach the database: its own policy comes with the rest of the chart.

**5. First sign-in.** The API makes the local account at its first start, `breakglass`
here, with the password `ADMIN_PASSWORD`. Sign in with it, and give the platform admin
role to someone in the directory. Afterwards keep it for emergencies; every sign-in with
it is audited. Without `ADMIN_PASSWORD`, the API generates a password and logs it once.
To set a new one later:

```sh
kubectl -n oci-sync exec -i deploy/oci-sync-api -- /oci-sync breakglass breakglass < password-file
```

**6. Set up**, all in the interface: a signing key, source registries, projects, and a
risk manager for each project.

### Signing keys

The token or role of the builder needs to sign, and nothing else:

| Service | Permission | Reference |
|---|---|---|
| Vault, OpenBao | `path "transit/sign/*" { capabilities = ["update"] }` | `transit/oci-sync@1`, always with the version |
| AWS KMS | `kms:Sign` on an asymmetric `SIGN_VERIFY` key | the key's ARN |
| Azure Key Vault | `keys/sign` | the URL of a key version |
| PKCS#11 | a PIN that can sign | `token label/key label` |

Create the key there, not exportable, and have your CA issue a code signing
certificate for its public key: key usage *digital signature* (critical), extended key
usage *code signing*, and a subject with country, state and organization, so that
policies can name it. **The CA should issue nothing else**: Kyverno can only pin the
CA. Add the key under Platform → Signing and trust with the chain, leaf first.

### Without signing

Signing is a switch of the builder's configuration, off by default:
`signing.enabled` in the chart, `OCISYNC_SIGNING_ENABLED` otherwise. Off, no key
service is contacted, and none is needed. Scans, the gate, accepted risks and trust
policies apply as before. The SBOM, the VEX and the
[admission attestation](#admission-attestations) are still made and attached as
referrers, unsigned, and the attestation says `"signed": false`. Upstream signatures
are carried over.

What is lost is the proof: anybody who can push to the internal registry can put an image
there that looks the same, and clusters that require our signature refuse what was pushed
unsigned. So every page of the interface shows *Evaluation mode: signing disabled,
admitted images cannot be verified in production*, the image page and the push history
mark these images *Unsigned*, and `GET /api/v1/system/status` reports `"evaluationMode":
true`. Platform → Signing and trust shows the switch, but cannot change it.

**Turning it on** is a configuration change and a restart of the builder, without a
migration: `signing.enabled: true` and a key service, then a key under Platform → Signing
and trust. **Start backfill** there, or `POST /api/v1/platform/signing/backfill`, then
signs every image in the internal registry that no key of ours signed, by its digest,
and issues its attestation again, signed. Nothing is pulled, scanned or imported again.
The page shows its progress, and the audit log records who started it and how it ended.
A change of key service or certificate later works the same way: activating the new key
signs everything again, and older signatures stay as long as their key is kept.

For testing, the key can be a file: `signing.keyFile.secret` (`OCISYNC_SIGN_KEY_DIR`), a
Secret of PEM private keys, added as source *Key file* with the file's name as reference.
The key is then in the cluster, readable by whoever can read that Secret: never in
production. Notation plugins are on the roadmap.

**Turning it off** works the same way, and keeps the signatures that exist. Nothing is
signed again while it is off, not even after a rotation, and attestations are issued
unsigned.

### HSM (PKCS#11)

The HSM's library needs cgo, so a sidecar loads it. The builder talks to it over a
socket only their own user can open.

```yaml
signing:
  enabled: true
  pkcs11:
    enabled: true
    image: registry.internal/platform/oci-sync-p11@sha256:... # docker build --target oci-sync-p11 .
    module: /opt/hsm/lib/libpkcs11.so
    pinSecret: oci-sync-hsm # key PIN
    extraVolumes: [{name: hsm, image: {reference: "registry.internal/platform/hsm-client@sha256:..."}}]
    extraVolumeMounts: [{name: hsm, mountPath: /opt/hsm, readOnly: true}]
```

The image volume in this example needs a Kubernetes that has them enabled; any other
volume with the library does as well. Without the chart, the sidecar reads `OCISYNC_P11_SOCKET`, `OCISYNC_P11_MODULE` and
`OCISYNC_P11_PIN_FILE`.

## Configuration

The chart sets what it knows from its values. Everything else goes to `api.env` or
`builder.env`, without the prefix: `builder: {env: {MAX_IMAGE_GB: 40}}`. Every
`OCISYNC_X` can be `OCISYNC_X_FILE` instead, the path of a file that holds the value.

### Switches

Every service outside has a switch, off by default, so that the
[minimal setup](#try-oci-sync-in-5-minutes) needs none of them. At startup OCI Sync
checks its configuration: a switch that is on but misses what it needs, or a setting of
a service whose switch is off, stops it with a message that says which. A service that
is switched off is never contacted.

| Chart | Variable | Off | On needs |
|---|---|---|---|
| `signing.enabled` | `OCISYNC_SIGNING_ENABLED` (builder) | [unsigned, evaluation mode](#without-signing) | a key service: one of the signing settings of the [builder](#configuration) |
| `auth.ldap.enabled` | `OCISYNC_LDAP_ENABLED` (API) | the local administrator is the only account; it may own projects and decide its own risk requests, and the audit log marks each such decision `evaluationMode`. Two risk managers return with the directory | `OCISYNC_LDAP_URL`, the bind DN and password, the base DN |
| `notifications.email.enabled` | `OCISYNC_EMAIL_ENABLED` (builder) | no mail | `OCISYNC_SMTP_HOST`, `OCISYNC_SMTP_FROM` |
| `notifications.webhook.enabled` | `OCISYNC_WEBHOOKS_ENABLED` (builder) | project webhooks are not called | nothing |
| `auth.oidc.enabled` | `OCISYNC_OIDC_ENABLED` | | on the roadmap: `true` is refused |
| `dependencyTrack.enabled` | `OCISYNC_DEPENDENCY_TRACK_ENABLED` | | on the roadmap: `true` is refused |

[Malware scanning](#malware-scanning) is switched by a platform admin, in Platform
settings → Malware scanning. The configuration only says where clamd is
(`malwareScan.clamav`, `OCISYNC_CLAMD_ADDRESS`): without it, scanning cannot be switched
on and clamd is never contacted.

**From an earlier version**, set the switch of every service you use: a key service,
SMTP, webhook or LDAP setting without it now stops OCI Sync at startup. An installation
that already had signing keeps the database's setting until the builder starts with the
switch, which then decides.

**Both**

| Variable | Default | |
|---|---|---|
| `OCISYNC_DATABASE_URL` | | Of the service role, not the owner |
| `OCISYNC_APP_PASSWORD` | | Only for `oci-sync migrate <role>`: it then creates the service role with this password, or sets it. Without it, you create the role |
| `OCISYNC_REGISTRY_HOST` | `registry.internal` | The internal registry |
| `OCISYNC_METRICS_LISTEN` | `:9090` | `/metrics`, `/healthz`, `/readyz`. Never expose it |
| `OCISYNC_SECRETS_PROVIDER` | `hpke` | `hpke`, `vault` (transit: the API encrypts, the builder decrypts) or `awskms` |
| `OCISYNC_VAULT_ADDR`, `OCISYNC_VAULT_CA_FILE`, `OCISYNC_VAULT_MOUNT`, `OCISYNC_VAULT_KEY`, `OCISYNC_VAULT_TOKEN_PATH` | `transit`, `oci-sync` | For `vault` |
| `OCISYNC_KMS_KEY_ID`, `OCISYNC_KMS_REGION` | | For `awskms` |
| `OCISYNC_TAG_TTL` | `1h` | How long a tag list is reused |

**API**

| Variable | Default | |
|---|---|---|
| `OCISYNC_LISTEN` | `:8443` | |
| `OCISYNC_TLS_CERT`, `OCISYNC_TLS_KEY` | | Required. Read at start: restart after renewing |
| `OCISYNC_INSECURE_HTTP` | | `true` serves plain HTTP. Development only |
| `OCISYNC_TRUSTED_PROXIES` | | Networks whose `X-Forwarded-For` is believed |
| `OCISYNC_HPKE_PUBLIC_KEY` | | For `hpke`. The API refuses to start with the private one |
| `OCISYNC_ADMIN_USERNAME` | `admin` | The local administrator, made at the first start if no local account exists |
| `OCISYNC_ADMIN_PASSWORD` | | Its password, 16 characters or more, best as `_FILE`. Empty: generated, and logged once. Given for an existing account of that name, it replaces its password |
| `OCISYNC_LDAP_ENABLED` | `false` | [Switch](#switches) of the directory. Off: only the local administrator |
| `OCISYNC_OIDC_ENABLED` | `false` | Reserved: OIDC is on the roadmap |
| `OCISYNC_LDAP_URL` | | `ldaps://`, or `ldap://` with StartTLS |
| `OCISYNC_LDAP_CA_FILE` | system | |
| `OCISYNC_LDAP_BIND_DN`, `OCISYNC_LDAP_BIND_PASSWORD`, `OCISYNC_LDAP_BASE_DN` | | The service account that searches |
| `OCISYNC_LDAP_USER_FILTER` | `(&(objectClass=person)(uid=%s))` | Active Directory: `(&(objectClass=user)(sAMAccountName=%s))` |
| `OCISYNC_LDAP_USERNAME_ATTR`, `OCISYNC_LDAP_DISPLAY_NAME_ATTR`, `OCISYNC_LDAP_EMAIL_ATTR` | `uid`, `cn`, `mail` | |
| `OCISYNC_LDAP_GROUP_BASE_DN` | | Where groups are. Empty: groups are off |
| `OCISYNC_LDAP_GROUP_FILTER` | `(&(objectClass=groupOfNames)(cn=%s))` | Finds a group by its name. Active Directory: `(&(objectClass=group)(cn=%s))` |
| `OCISYNC_LDAP_MEMBER_FILTER` | `(&(objectClass=groupOfNames)(member=%s))` | Finds a user's groups by the user's DN. Active Directory, with nested groups: `(&(objectClass=group)(member:1.2.840.113556.1.4.1941:=%s))` |
| `OCISYNC_LDAP_GROUP_NAME_ATTR` | `cn` | |

**Builder**

| Variable | Default | |
|---|---|---|
| `OCISYNC_REGISTRY_AUTH` | `basic` | How the builder signs in to the internal registry: `basic` with the user and password below (also ACR, and Google with `_json_key`), `ecr` with its AWS identity (IRSA), `gcp` with its Google default credentials (workload identity) |
| `OCISYNC_REGISTRY_USER`, `OCISYNC_REGISTRY_PASSWORD` | | Required with `basic`, and only then. The account that pushes |
| `OCISYNC_REGISTRY_CA_FILE` | system | |
| `OCISYNC_HPKE_PRIVATE_KEY` | | For `hpke` |
| `OCISYNC_PROXY_URL` | | The corporate proxy. Without it, only what is marked *direct* is reachable |
| `OCISYNC_PROXY_CA_FILE` | system | Of a proxy that inspects TLS |
| `OCISYNC_DATA_DIR` | `/var/lib/oci-sync` | Cache, databases and work files |
| `OCISYNC_MAX_IMAGE_GB`, `OCISYNC_MAX_UNPACKED_GB` | `20`, `60` | Larger images are refused |
| `OCISYNC_SCAN_MEMORY_MB`, `OCISYNC_SCAN_TIMEOUT` | `4096`, `20m` | Per scan. Four run at once |
| `OCISYNC_SCAN_NO_SANDBOX` | | `true` runs scanners unconfined, on kernels without Landlock. Do not |
| `OCISYNC_SBOM_FORMATS` | `cyclonedx` | The [SBOMs](#admission-attestations) made and attached to each image: `cyclonedx`, or `cyclonedx,spdx`. CycloneDX is always made. A change applies to images analysed from then on |
| `OCISYNC_MAVEN_URLS` | Maven Central | Mirrors, in order, separated by commas |
| `OCISYNC_MAVEN_USER`, `OCISYNC_MAVEN_PASSWORD`, `OCISYNC_MAVEN_CA_FILE` | | |
| `OCISYNC_MAVEN_DIRECT` | | `true` skips the proxy, for a mirror inside |
| `OCISYNC_FEED_PROJECT` | `oci-sync-db` | Where the databases are kept in the internal registry |
| `OCISYNC_FEEDS_DIRECT` | | `true` skips the proxy for databases |
| `OCISYNC_FEED_TRIVY_DB`, `OCISYNC_FEED_TRIVY_JAVA_DB`, `OCISYNC_FEED_TRIVY_CHECKS` | Docker Hub, `aquasec/*` | OCI references |
| `OCISYNC_FEED_OSV`, `OCISYNC_FEED_NVD`, `OCISYNC_FEED_KEV`, `OCISYNC_FEED_EPSS` | public sources | URLs |
| `OCISYNC_FEED_OSV_ECOSYSTEMS` | 21 ecosystems | An ecosystem that is left out makes images that need it incomplete |
| `OCISYNC_SIGNING_ENABLED` | `false` | [Switch](#switches) of signing, and of every signing setting below |
| `OCISYNC_SIGN_VAULT_ADDR`, `OCISYNC_SIGN_VAULT_TOKEN_PATH`, `OCISYNC_SIGN_VAULT_CA_FILE` | | The token is read again for every signature |
| `OCISYNC_SIGN_KEY_DIR` | | A directory of PEM private keys, for testing only: source *Key file*, by file name |
| `OCISYNC_SIGN_AWS_KMS`, `OCISYNC_SIGN_AZURE` | | `true`. They use the pod's workload identity |
| `OCISYNC_SIGN_PKCS11_SOCKET` | | The sidecar's socket |
| `OCISYNC_ATTESTATION_FORMATS` | `notation` | How [admission attestations](#admission-attestations) are signed: `notation`, `cosign` or `notation,cosign`. cosign needs an ECDSA P-256 key |
| `OCISYNC_ATTESTATION_DAYS` | `30` | The longest an attestation is valid, 1 to 90. A revocation reaches clusters within this time |
| `OCISYNC_DEPENDENCY_TRACK_ENABLED` | `false` | Reserved: Dependency-Track is on the roadmap |
| `OCISYNC_EMAIL_ENABLED` | `false` | [Switch](#switches) of mail, and of every SMTP setting |
| `OCISYNC_SMTP_HOST`, `OCISYNC_SMTP_PORT`, `OCISYNC_SMTP_TLS`, `OCISYNC_SMTP_FROM` | `587`, `starttls` | TLS is `starttls` or `implicit`, never off |
| `OCISYNC_SMTP_USER`, `OCISYNC_SMTP_PASSWORD`, `OCISYNC_SMTP_CA_FILE` | | |
| `OCISYNC_WEBHOOKS_ENABLED` | `false` | [Switch](#switches) of project webhooks |
| `OCISYNC_WEBHOOKS_DIRECT`, `OCISYNC_WEBHOOKS_PRIVATE` | | `true` skips the proxy, and then allows private addresses |
| `OCISYNC_CLAMD_ADDRESS` | | `host:port` of clamd, such as `clamav:3310`. With it, a platform admin can switch [malware scanning](#malware-scanning) on |
| `OCISYNC_MALWARE_CONCURRENCY` | `4` | Files sent to clamd at once, across every run. At most clamd's `MaxThreads` |

## Firewall allowlist

Only the builder talks to the outside, and only over HTTPS. **Platform → Firewall allowlist** lists
every host it needs, why, and whether through the proxy. It follows from the enabled
registries and databases, and from what the builder really contacted. Download it as
CSV for the firewall team, or fetch it:
`curl -H "Authorization: Bearer $TOKEN" https://oci-sync.corp.example/api/v1/platform/firewall.csv`

A host is `observed` (contacted), `configured`, or `documented` (by the vendor). Content
delivery networks change: after adding a registry, test it with a sample repository,
so that its CDN hosts are observed before the first run.

With default sources and no registry added, the builder needs these on port 443:

| Host | For |
|---|---|
| `registry-1.docker.io`, `auth.docker.io`, `production.cloudfront.docker.com` | Trivy's databases and checks, and Docker Hub |
| `osv-vulnerabilities.storage.googleapis.com` | OSV |
| `nvd.nist.gov` | CVSS and CWE |
| `www.cisa.gov` | Known exploited vulnerabilities |
| `epss.empiricalsecurity.com` | EPSS |
| `repo1.maven.org` | Maven dependencies. Point `OCISYNC_MAVEN_URLS` at your mirror to drop it |

Typical registries add these. Vendors change them, so what is observed counts:

| Registry | Hosts |
|---|---|
| quay.io | `quay.io`, `cdn.quay.io`, `cdn01.quay.io` … `cdn06.quay.io` |
| ghcr.io | `ghcr.io`, `pkg-containers.githubusercontent.com` |
| registry.k8s.io | `registry.k8s.io`, and the region's `*.pkg.dev` and S3 hosts: see what is observed |
| gcr.io, Artifact Registry | the host itself, `storage.googleapis.com`, and `oauth2.googleapis.com` with a service account |
| ECR | the registry's host, `api.ecr.<region>.amazonaws.com`, `sts.<region>.amazonaws.com`, `prod-<region>-starport-layer-bucket.s3.<region>.amazonaws.com` |

Connections inside your network are yours to open; the chart's NetworkPolicies need
their addresses:

| From | To | Port |
|---|---|---|
| ingress controller | api | 8443 |
| Prometheus | api, builder | 9090 |
| api, builder, migrate | PostgreSQL | 5432 |
| api | LDAP | 636 |
| builder | internal registry | 443 |
| builder | proxy | 3128 |
| builder (and the api, with `secretsProvider: vault`) | Vault | 8200 |
| builder | SMTP | 587 |
| builder | webhook receivers | through the proxy, unless `OCISYNC_WEBHOOKS_DIRECT` |

Names are resolved by the proxy where there is one. Direct connections never go to
link-local or metadata addresses, and to private addresses only where an administrator
allowed it. Nothing connects to the internal registry's clients, and the internal
network needs no way out.

## Key rotation

**Signing key.** No image is pulled again, and nothing stops working in between:

1. Create the new key in the key service and get its certificate. For Vault, rotating
   the transit key is enough: the reference then ends in `@2`.
2. Add it under Platform → Signing and trust **without** activating it. It is *staged*, and a test
   signature proves that it works.
3. Download the admission policy again (Platform → Signing and trust → Export for the cluster) and apply it, so that
   clusters trust both keys. With the same CA and subject, nothing changes there.
4. Activate it. The old key becomes *verify only*, and everything in the internal
   registry is signed again in the background. The old signature is verified first.
   Admission attestations are issued again with the new key.
5. When the old key shows 0 pending (`ocisync_resign_pending`), delete it in OCI Sync, and
   export and apply the policy once more. Then retire it in the key service.

Certificates warn 60 days ahead, in the interface and with
`OCISyncSigningKeyExpiring`. Renewing a certificate for the same key is a rotation as well.
After a key was **compromised**, do the same, but remove it from the admission policy
first: what is not signed again yet cannot be deployed until it is.

**Registry credentials' encryption key (HPKE).** Run `oci-sync keygen`, replace both
Secrets, restart both, and enter every registry's password and every webhook again: what
was encrypted with the old key cannot be read any more. With `vault` or `awskms`, rotate in
the key service instead; old ciphertexts stay readable.

**Everything else.** Replace the Secret and restart what uses it. The Vault token for
signing is read again for every signature, and needs no restart. Upstream trust keys
are part of trust policies: edit the policy, test it, save it.

## Cache settings

The builder keeps pulled layers to push them, to rescan, and not to download a layer
twice. It is not a registry, and nothing else can read it. Under Platform → Builder cache:

| Setting | Default | |
|---|---|---|
| Quota | 500 GB | Before a pull, the oldest images make room. Age counts from the pull, not from the last use |
| Retention | 7 days | Older images are deleted every day at 07:00 UTC. A lowered quota takes effect then, or with the next pull |

Images are deleted earlier when they are blocked, and layers when no image uses them. A
blocked image is judged again from its stored inventory, without another pull, until it
passes. **Purge** deletes every image that no run uses at that moment. An image that is larger
than the quota is refused.

The volume must hold the quota, about 10 GB of databases, and up to
`OCISYNC_MAX_UNPACKED_GB` per running scan. The chart's 620 GB fit the defaults for
typical images; lower the quota if the volume is smaller. An alert fires at 90%.

To grow: raise `builder.persistence.size` (the storage class must allow expansion),
upgrade, then raise the quota. To move it, use a new claim: the cache fills itself again.

## Vulnerability databases

The builder fetches them every 6 hours, right after the first start, and after it was
down. It validates each, and stores it in the internal registry (`oci-sync-db`). Scans
use exactly what was validated. A version that is damaged, older, or much smaller than
the last one is refused, and the last good one stays in use.

Change the limits under Platform → Vulnerability databases.

| Name | For | Too old after |
|---|---|---|
| `trivy-db`, `osv` | Finding vulnerabilities. **If one is too old, every scan is incomplete, and nothing is pushed** | 48 hours |
| `trivy-java-db` | Java archives. The same applies | 10 days |
| `nvd`, `kev`, `epss` | Scores, known exploitation, likelihood of exploitation. They never block | 7 days |
| `trivy-checks` | Misconfigurations in charts. Never blocks | a year |

Turning off `trivy-db` makes RPM distributions unscannable: OSV cannot judge them. A new
database means a new scan of everything that is current, from stored inventories.

## Malware scanning

A compromised upstream image can hold a malicious file and no known CVE. With malware
scanning on, the builder scans every layer of every platform of each image, and each
chart archive, with [ClamAV](https://www.clamav.net)'s clamd. It sends the files one by
one, as it decompresses the layer: nothing is unpacked to disk. Any detection blocks the
image (status *blocked*), unless a risk manager overrides it. It is off by default:
then nothing is scanned, and attestations have no `malware` gate.

ClamAV is GPL. OCI Sync does not link it: it talks to clamd over TCP (`INSTREAM`), so
clamd runs as a service of its own. Other engines can be added behind the same
interface.

### Enable it

First give the builder a clamd, then switch scanning on in **Platform settings →
Malware scanning**. The page shows the ClamAV database's version and age, and refuses to
switch on while the builder has no clamd, or while its last check of clamd failed. The
switch and the [limits](#limits) apply from the next decision, without a restart, to
every project, and are in the audit log (`platform.malware_updated`). Switching on or
off issues every attestation again, with or without the `malware` gate.

* **Compose**: in `.env`, `COMPOSE_PROFILES=malware` and `CLAMD_ADDRESS=clamav:3310`.
  The profile runs `clamav/clamav` with freshclam, and keeps the signatures in the volume
  `clamav-db`. The first start downloads a few hundred MB.
* **Helm, clamd deployed by the chart**:
  `malwareScan: {clamav: {deploy: true}}`. It runs clamd and freshclam in
  a StatefulSet with a volume for the signatures, with 2 GiB of memory requested and 4 GiB
  allowed: the signatures take 1 to 2 GB, twice that while a new database loads. Its
  image starts as root to own its volume, then runs as the user `clamav`: its namespace
  needs the "baseline" Pod Security Standard. Only the builder may reach it.
* **An existing clamd**: `malwareScan: {clamav: {address: clamd.security:3310}}`
  (`OCISYNC_CLAMD_ADDRESS`), and its address in `networkPolicy.clamd.to`. clamd must
  listen on TCP (`TCPSocket`).

While scanning is switched on, the builder does not start without a clamd that answers:
it waits up to 3 minutes for one that is still loading its database, then stops with a
message that says what is wrong. Switched off, it only warns.

freshclam updates the signatures every hour when it can reach `database.clamav.net`,
directly or through the proxy (the chart passes `proxy.url` to it). **Air-gapped**, run
a private mirror with [cvdupdate](https://github.com/Cisco-Talos/cvdupdate) where the
internet is reachable, through the proxy (`cvd config set --dbdir …`, then `cvd update`
each day and `cvd serve`, or serve the directory with any web server), and point
freshclam at it: `malwareScan.clamav.privateMirror: https://clamav-mirror.internal`
with Helm, or `FRESHCLAM_CONF_PrivateMirror=https://clamav-mirror.internal` in
`clamav.env` next to `compose.yaml`. A database older than the setting *Database too
old after* (3 days) raises a warning, the metric `ocisync_malware_db_age_seconds` and the alert
`OCISyncMalwareDatabaseStale`. Scans go on with it.

### Limits

In Platform settings → Malware scanning:

| Setting | Default | |
|---|---|---|
| Largest file | 100 MB | A larger file is skipped. clamd's `StreamMaxLength` (and `MaxFileSize`) must be at least this, or clamd refuses it and it is skipped too: the chart (`malwareScan.clamav.streamMaxLengthMB`) and the Compose profile set both to 100M |
| Largest layer, unpacked | 10 GB | The rest of a larger layer is skipped |
| Time per layer | 15 minutes | |
| Keep a result for | 24 hours | How long a result made with an older database stays current, up to 720. 0: at every new database |
| Database too old after | 72 hours | A warning, and the metric `ocisync_malware_db_age_seconds` |

In the configuration, `OCISYNC_MALWARE_CONCURRENCY` (`malwareScan.concurrency`, 4) is how
many files are sent to clamd at once, across every run: at most clamd's `MaxThreads`.

A file that is over a limit, or that clamd cannot read, is **skipped with its reason,
never taken as clean**. What a project does then is its setting (Settings → *Push what
could not be scanned for malware completely*): fail closed, the default, makes the image
*incomplete*; fail open pushes it, and the gate's reason in the attestation says what was
not scanned. A clamd that fails or times out counts the same way. A detection blocks
either way.

clamd has limits of its own: `MaxScanSize` and `MaxFiles` bound what it reads inside an
archive, and it says nothing of what goes beyond them, unless `AlertExceedsMax yes`,
which reports it as `Heuristics.Limits.Exceeded`: a detection, which then blocks.

Results are kept by layer digest: a layer that many images share is scanned once. A
result is current while clamd has the database it was made with, or for *Keep a result
for* after that; then the next run of a rule that selects it scans it again, with the
database there is then. 0 rescans at every new database,
which with hourly updates means every layer, every hour. A rescan that finds something
in an image that was pushed makes its next attestation `"admitted": false`, within the
hour.

### Overrides

A detection that is a false positive is let through by an **override**: a developer or
owner asks for it from the image page (Images → the platform → Malware), with a
justification and an expiry no later than a High risk may be accepted (8 months by
default), and a risk manager other than them validates it, as for a
[risk acceptance](#risk-acceptances-as-vex). It covers that one file, in that one layer,
flagged by that one signature, in that one project: anything else in the image still
blocks. The requests are under Risk whitelist → Malware overrides; their notifications
are those of risk requests. Each step is in the audit log. A risk manager can reject a
validated override, which revokes it like a risk. Overrides are not VEX statements.

The admission attestation has a `malware` gate with the engine, the database version, and
the numbers of files scanned and skipped, and lists each override it relies on in
`malwareOverrides`. The full result is attached to each platform image as a referrer of
type `application/vnd.ocisync.malware-report.v1+json`: every layer, its database, what
was skipped and why, and each detection with its path and signature.

```sh
oras discover --artifact-type application/vnd.ocisync.malware-report.v1+json $IMAGE@$PLATFORM_DIGEST
```

### What it detects

ClamAV finds known malware by signature: viruses, trojans, web shells, miners,
backdoored binaries and scripts whose samples are in its database, as well as some
malicious documents and packed executables. It looks inside archives in a layer (zip,
jar, tar, gzip and others) itself, within its limits.

It does not find:

* what is not known yet: a new or targeted implant has no signature;
* malicious code that looks ordinary: a typosquatted package, a compromised dependency,
  a backdoor in source code or a build script. Those are a matter for provenance
  (upstream trust policies), the SBOM and review;
* what happens at runtime: an image that downloads something when it starts is clean
  when it is scanned;
* what is skipped: files over the limits, and what clamd does not read in an archive.

A clean result means that nothing known was found, not that the image is safe.

## People and roles

| Role | Given by | May |
|---|---|---|
| Platform admin | platform admin, to users or groups | Registries, keys, trust, databases, cache, projects, the audit log. Has an owner's rights in every project, but decides on risks only as its risk manager |
| Auditor | platform admin, to users or groups | Read every project, decide nothing |
| Risk manager | platform admin, per project | Accept or reject risks. Never their own, except [without a directory](#switches) |
| Owner | platform admin, then owners, to users or groups | Project settings, members, allowed registries |
| Developer | owner, to users or groups | Rules, runs, risk requests |
| Read only | owner, to users or groups | Read |

* A High or Critical finding blocks until a risk manager validates a request for that CVE,
  in that package version, in that repository. The requester can never validate. A known
  exploited CVE needs **two** risk managers, so give such projects two.
* High residual risk can be accepted for at most 8 months, and Critical never. A project
  can only make the platform's limits stricter.
* Accounts come from the directory, and are checked again every hour. Who disappears from
  it loses access; if the directory is down, access lasts 24 hours.
* A role can be given to a directory group, once [groups are set up](#configuration): every
  member has it. Someone with several roles in a project has the highest. Who is in a group
  is read at sign-in and at the hourly check. Risk managers are always people.
* API tokens (your name → API tokens) can do what their owner can, except create tokens.

## Cluster admission

OCI Sync signs, unless [that is off](#without-signing); the cluster has to check. Platform → Signing and trust → Export for the cluster has the policy for
[Kyverno](examples/cluster/kyverno.yaml), [Ratify](examples/cluster/ratify.yaml) or the
`notation` command. Apply
[only-internal-registry.yaml](examples/cluster/only-internal-registry.yaml) as well: a
policy about signatures says nothing about images from elsewhere. Change
`registry.internal` in it to your registry.

### Admission attestations

A signature says that OCI Sync pushed an image. An attestation says why: every image that
passes the gate gets a signed [in-toto statement](https://github.com/in-toto/attestation)
of the decision, attached to it as a referrer before its tag is moved. Its predicate,
`https://github.com/oci-sync/oci-sync/attestation/admission/v1`, is defined by
[a JSON schema](docs/attestation/admission-v1.schema.json): the project, the sync rule
and its version, the upstream image and its original digest, the version of the risk and
trust policies, each gate with its result and reason, the digests of the SBOMs and scan
reports, and each accepted risk with its justification, requester, approvers and expiry.
With [malware scanning](#malware-scanning) on, there is a `malware` gate too, and the
overrides it relies on. Fields are only added to this predicate, never removed or
changed, and each added one is optional: the schema describes them all.

The SBOM is CycloneDX JSON, made by syft, which Dependency-Track and most tools read; with
`OCISYNC_SBOM_FORMATS=cyclonedx,spdx` there is an SPDX JSON one as well. Each is a referrer
of the platform image it describes, of type `application/vnd.cyclonedx+json` (or
`application/spdx+json`), and the attestation names it by the digest of that referrer:

```sh
oras discover --artifact-type application/vnd.cyclonedx+json $IMAGE@$PLATFORM_DIGEST
```

It is signed with the active signing key, in the formats of `OCISYNC_ATTESTATION_FORMATS`:

* **notation**: the statement is a referrer of type
  `application/vnd.oci-sync.admission.v1+json`, and has a Notation signature that
  expires with it.
* **cosign**: a Sigstore bundle, attached as cosign v3 attaches one, with a DSSE
  signature by the same key. There is no transparency log: the key is yours.

**Attestations are short-lived.** Each is valid until `validUntil`: at most
`OCISYNC_ATTESTATION_DAYS`, and never past the last day of an accepted risk it relies on.
OCI Sync issues a new one three days before (a tenth of the lifetime, if shorter), and
whenever the decision changes: an accepted risk expired, was revoked or renewed, or the
key was rotated. The new one names the old one in `supersedes`, and says
`"admitted": false` when the image no longer passes. Nothing is deleted, and an image
pushed before keeps its tag: the old attestation stops verifying when it expires.

What that means in a cluster:

* An accepted risk that expires stops counting at the end of its day, exactly: so does
  the attestation.
* A revoked risk (a risk manager rejects a validated entry) reaches a cluster that
  checks Notation attestations once the previous attestation expires, that is within
  `OCISYNC_ATTESTATION_DAYS`. Kyverno checks the first attestation that verifies, not
  the newest. With cosign, Kyverno picks the newest by its `timestamp`.
* Kyverno refuses to verify an image with more than 50 attestations of one type, and a
  renewal adds one. With 30 days, an image that never changes gets there after about four
  years; with 7, after one. Shorter is faster to revoke, and reaches that limit sooner.

Verify one by hand. For `notation`, the export for the `notation` command (Platform →
Signing and trust → Export for the cluster) has the CA and a trust policy at the
`strict` level, which checks expiry:

```sh
IMAGE=registry.internal/team/up/library/nginx
DIGEST=$(oras resolve $IMAGE:1.29)
# its attestations; the one in use is the newest
oras discover --artifact-type application/vnd.oci-sync.admission.v1+json $IMAGE@$DIGEST
notation verify $IMAGE@sha256:<attestation digest>

# cosign: the public key of the signing certificate (the first of the chain), no log
openssl x509 -in signing-cert.pem -noout -pubkey > oci-sync.pub
cosign verify-attestation --key oci-sync.pub --insecure-ignore-tlog=true \
  --type https://github.com/oci-sync/oci-sync/attestation/admission/v1 $IMAGE@$DIGEST
```

[deploy/verify/kyverno/verify-admitted-images.yaml](deploy/verify/kyverno/verify-admitted-images.yaml)
makes a cluster require one for every image from `registry.internal/*`: put your CA in
it.

## Risk acceptances as VEX

Each whitelist entry is a [VEX](https://openvex.dev) statement. Whoever requests one
says what is true of the image:

| Status | Means | Also needs |
|---|---|---|
| Affected, risk accepted | The image is exposed; the risk is accepted, mitigated or waits for a fix | Treatment, as before |
| Not affected | It cannot be exploited here | One of the five OpenVEX justifications: `component_not_present`, `vulnerable_code_not_present`, `vulnerable_code_not_in_execute_path`, `vulnerable_code_cannot_be_controlled_by_adversary`, `inline_mitigations_already_exist` |
| Fixed | The installed version has the fix, although the scanner says otherwise | |

Each needs the same validation, by a risk manager who is not the requester, and lets the
finding through once validated. An entry records the vulnerability, the image as a
`pkg:oci` purl, the packages as purls from the SBOM, the status, the justification code and
text, the requester, the approvers, and when it was created and expires.

**Export.** Risk whitelist → Export register → OpenVEX or CycloneDX VEX, or:

```sh
curl -H "Authorization: Bearer $TOKEN" \
  "https://oci-sync.corp.example/api/v1/projects/$PROJECT_ID/vex?format=cyclonedx"   # or openvex
```

It holds what is in force now: validated entries that have not expired, and open requests
as `under_investigation` (`in_triage` in CycloneDX). Rejected, withdrawn, replaced and
expired entries are left out; the register (CSV or PDF) has those. An image is
named by repository, without a digest, since an entry covers that package version in
every tag. Neither format has a field for approvers or expiry: they are in the notes, and
in CycloneDX also in the `oci-sync:expires` property. Dependency-Track imports CycloneDX
VEX into a project; how it matches these packages to its components is not tested yet.

**At admission.** An image admitted thanks to accepted risks gets, next to its admission
attestation, an OpenVEX in-toto attestation (predicate type `https://openvex.dev/ns`) of
those risks: signed with the same key in the same formats, valid as long, and re-issued
with it. The admission attestation names its digest in `vex`. Trivy reads it:

```sh
trivy image --vex oci $IMAGE@$DIGEST
```

Trivy hides the findings that are not affected or fixed, and still reports the accepted
ones. It checks no signature, and reads the first VEX attestation the registry lists, which
after a renewal may be an older one: for a decision, verify the admission attestation.
Verify the VEX attestation by hand as the admission one, with its own type:

```sh
oras discover --artifact-type application/vnd.in-toto+json $IMAGE@$DIGEST
notation verify $IMAGE@sha256:<VEX attestation digest>
cosign verify-attestation --key oci-sync.pub --insecure-ignore-tlog=true \
  --type https://openvex.dev/ns $IMAGE@$DIGEST
```

With cosign, both attestations are Sigstore bundles: count both toward Kyverno's limit of
50 per image.

## Monitoring

`/healthz` and `/readyz` are on the metrics port. Logs are JSON on stderr, and hold no
secrets. Alerts are in [alerts.yaml](deploy/helm/oci-sync/files/alerts.yaml). The builder
exports these, next to Go's and the process' own:

| Metric | |
|---|---|
| `ocisync_cache_used_bytes`, `ocisync_cache_quota_bytes`, `ocisync_cache_images`, `ocisync_cache_layers`, `ocisync_cache_oldest_seconds` | The cache |
| `ocisync_cache_hits_total`, `ocisync_cache_misses_total`, `ocisync_cache_saved_bytes_total` | What it saved |
| `ocisync_feed_enabled`, `ocisync_feed_age_seconds`, `ocisync_feed_max_age_seconds`, `ocisync_feed_failing` | Each database |
| `ocisync_signing_enabled`, `ocisync_signing_key_active`, `ocisync_signing_key_expiry_seconds`, `ocisync_resign_pending` | Signing keys |
| `ocisync_runs_open`, `ocisync_run_oldest_open_seconds`, `ocisync_rules_overdue`, `ocisync_runs_failed_day` | Runs |
| `ocisync_tags`, `ocisync_pushed_tags` | Tags by their newest state, and those in the internal registry |
| `ocisync_risks_pending`, `ocisync_risks_expiring` | Waiting for a decision; ending within 30 days |
| `ocisync_notifications_unsent` | Mail and webhooks that fail |
| `ocisync_malware_enabled`, `ocisync_malware_engine_failing`, `ocisync_malware_db_age_seconds`, `ocisync_malware_db_max_age_seconds` | [Malware scanning](#malware-scanning) and the ClamAV database. The rest are there only while it is on |
| `ocisync_malware_layers_scanned_total`, `ocisync_malware_layers_infected_total`, `ocisync_malware_layers_failed_total`, `ocisync_malware_cache_hits_total` | Layers scanned, with a detection, whose scan did not finish, and whose result was current |
| `ocisync_malware_detections_total`, `ocisync_malware_skipped_files_total` | Files flagged, and not scanned |
| `ocisync_malware_scan_seconds_total` | Time spent scanning: divided by the layers scanned, the time per layer |
| `ocisync_malware_overrides_pending` | Overrides waiting for a decision |

The API exports `ocisync_http_request_seconds`, by operation and status.

## Backup, upgrade, recovery

* **Back up** PostgreSQL, the HPKE private key (in your vault), and the Helm values. The
  builder's volume needs no backup. The internal registry has its own.
* **Upgrade** with `helm upgrade`. Migrations run first, and the old version keeps working
  while they do. Take a backup before: there is no automatic way back. The API is
  updated without interruption; the builder stops, and continues where it was.
* **Restore**: the database, then start. Runs continue; a daily job compares with the
  internal registry, and whatever is missing there is pushed again at its next run.
* **Lost HPKE key**: make a new pair and enter the credentials again. Nothing else is lost.
* **Locked out**: set a new break-glass password, as at the first sign-in.

## Troubleshooting

| What you see | Why |
|---|---|
| Every image is *incomplete* | A database is missing or too old: Platform → Vulnerability databases. Right after the installation, the first download takes a while |
| *blocked*: "malware found" | The image page's Malware card says which file, layer and signature. A false positive needs an [override](#overrides) |
| *incomplete*: "malware scan … not scanned completely" | A file over a [limit](#limits), or clamd failed or timed out. Raise the limit (and clamd's `StreamMaxLength` with it), or let the project fail open |
| The builder does not start: "clamd at … does not answer" | `OCISYNC_CLAMD_ADDRESS`, the network policy, or clamd without a database yet: its first start downloads one. Or switch scanning off in Platform settings |
| Malware scanning cannot be switched on | "The builder has no clamd": set `OCISYNC_CLAMD_ADDRESS` and restart the builder. "did not answer the builder's last check": as above; the builder checks every 15 minutes |
| *incomplete*: Maven | The mirror answered 429 or 5xx. The run tries again by itself |
| *failed*: no signing key is active | Add one and activate it, or [switch signing off](#without-signing) |
| OCI Sync does not start: "…is not true" | A setting of a service whose [switch](#switches) is off. Switch it on, or remove the setting |
| *failed*: Docker manifests | The internal registry must keep them: see [Requirements](#requirements) |
| *failed*: "does not list … among the referrers" | Without the Referrers API, something else rewrote the `sha256-<digest>` tag, or tag immutability refused it. The run tries again |
| A registry test times out | The proxy or firewall: the steps of the test say which host. Without a proxy, the registry must be *direct*, and the builder's egress open |
| "private addresses" | Direct registries inside need *allow private addresses* |
| A rule selects nothing | Tags with a suffix (`1.29.1-alpine`) are pre-releases to a version range. Use a pattern |
| The builder does not start: data directory | Another builder uses the volume, or it is not writable for user 65532 |
| Scans fail: Landlock | The node's kernel or seccomp profile. See [Requirements](#requirements) |
| A user "does not exist" | They must match the LDAP filter exactly once |
| A group "does not exist" | It must match `OCISYNC_LDAP_GROUP_FILTER` exactly once, under `OCISYNC_LDAP_GROUP_BASE_DN` |
| A group's members have no access | `OCISYNC_LDAP_MEMBER_FILTER` must find the group by the member's DN. They get it at their next sign-in, or within the hour |
| Nobody can sign in after setting up groups | The service account must be allowed to search the groups: a failed group search refuses the sign-in |

## Development

Go 1.27, Node 24. Node is needed to build and never to run.

```sh
make build         # web interface and one static binary, bin/oci-sync
make test          # needs OCISYNC_TEST_DATABASE_URL, a throwaway PostgreSQL superuser
make e2e           # the whole platform in containers
make e2e-local     # the same as processes, where there is no Docker
make registries    # the push path against Zot and Distribution, in compose
make image         # oci-sync:dev
make alerts        # checks the alert rules with promtool
make generate      # after changing api/openapi.yaml or internal/db/queries
```

Tests use real services where the environment names them: `OCISYNC_TEST_ZOT`, `_BAO` and
`_GLAUTH` (binaries), and `_KUBE` (a directory with `etcd`, `kube-apiserver` and
`kubectl`). Without them those tests are skipped.

The API is described in [api/openapi.yaml](api/openapi.yaml), and the interface uses
nothing else. Signed in, you can read and try it with Swagger UI: *Account → API
documentation*, at `/api-docs`. Clients get the specification from
`/api/v1/openapi.yaml`.
