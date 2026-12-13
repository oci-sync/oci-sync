# OCI Sync Helm chart

The same image as [Docker Compose](../../compose/README.md), on Kubernetes. Only the
configuration differs.

## Getting started

On a test cluster, such as [kind](https://kind.sigs.k8s.io), with `kubectl`, `helm`,
`docker` and `openssl`. Its network plugin should enforce NetworkPolicy.

```sh
kind create cluster
deploy/helm/quickstart/quickstart.sh up
kubectl -n oci-sync port-forward svc/oci-sync-api 8443:443
```

`quickstart.sh` is the minimal evaluation, like `docker compose up` in
[deploy/compose](../../compose/README.md#try-it). It starts what OCI Sync needs in the
namespace `oci-sync`, PostgreSQL and Zot as the internal registry, from
[services.yaml](../quickstart/services.yaml), and nothing else. It makes their
certificates, passwords and keys in `deploy/helm/quickstart/state`, installs this chart
with [values-minimal.yaml](values-minimal.yaml), and prints the administrator's password. Their
data is gone when a pod restarts, and the builder wants 2 GB of memory and a 50 GB
volume. **None of it is for production.**

It runs `ghcr.io/oci-sync/oci-sync:main`. To run this checkout instead:

```sh
docker build --target oci-sync -t oci-sync:dev .
kind load docker-image oci-sync:dev
IMAGE=oci-sync:dev deploy/helm/quickstart/quickstart.sh up
```

Then, at https://localhost:8443 (its CA: `deploy/helm/quickstart/state/ca.pem`):

1. Sign in as `admin`, the only account: there is no directory.
2. Platform → Source registries: add `docker.io`, without sign-in, direct.
3. Platform → Projects: create a project, with `admin` as owner.
4. Allow the registry in the project's settings, and create a sync rule, for example
   `library/alpine` with tags `^3\.20$`.

Every switch to a service outside is off in `values-minimal.yaml`: `signing.enabled`,
`auth.ldap.enabled`, `notifications.email.enabled`, `notifications.webhook.enabled`, and
the reserved `auth.oidc.enabled` and `dependencyTrack.enabled`. So images are admitted
unsigned, and the interface says so. Each switch, and what it needs, is in
[Switches](https://oci-sync.github.io/oci-sync/latest/concepts/switches/); turning signing on later needs no migration,
only `signing.enabled`, a key service and a backfill
([how](https://oci-sync.github.io/oci-sync/latest/guides/signing-backfill/)). With your own PostgreSQL instead of the
quickstart's, change the two places its comments name.

The builder first downloads about 4 GB of vulnerability databases; the first scan waits
for them. `quickstart.sh down` removes everything but the builder's volume.

## Installing

For a real cluster, [Install with Helm](https://oci-sync.github.io/oci-sync/latest/getting-started/helm/) has every
step: the database roles, the image, the Secrets, the values and the first sign-in. The
least the chart needs, with Secrets of the default names (`oci-sync-migrate`,
`oci-sync-api`, `oci-sync-builder`, and `oci-sync-tls` for TLS):

```yaml
registryHost: registry.internal
auth:
  ldap:
    enabled: true
    url: ldaps://ldap.corp.example
    bindDN: cn=oci-sync,ou=services,dc=corp,dc=example
    baseDN: ou=people,dc=corp,dc=example
api: {secretKeys: [DATABASE_URL, LDAP_BIND_PASSWORD, HPKE_PUBLIC_KEY]}
proxy: {url: "http://proxy.corp.example:3128"}
networkPolicy:
  postgres: {to: [{ipBlock: {cidr: 10.0.0.5/32}}], ports: [5432]}
  registry: {to: [{ipBlock: {cidr: 10.0.1.5/32}}], ports: [443]}
  proxy: {to: [{ipBlock: {cidr: 10.0.2.5/32}}], ports: [3128]}
  ldap: {to: [{ipBlock: {cidr: 10.0.3.5/32}}], ports: [636]}
```

```sh
helm install oci-sync oci://ghcr.io/oci-sync/charts/oci-sync --version <version> -n oci-sync -f values.yaml
```

Every value is explained in [values.yaml](values.yaml), and the schema refuses a typo.
A switch that is on without what it needs, or a service's values without its switch,
are refused before anything is installed. Values of earlier versions: `ldap` is now
`auth.ldap`, `smtp` is `notifications.email`, and each needs `enabled: true`, as does
`signing` with a key service.

## What it deploys

| Object | What |
|---|---|
| Deployment `<release>-api` | the web interface and API, two replicas, with a PodDisruptionBudget |
| StatefulSet `<release>-builder` | the one builder, with its volume for the cache and databases |
| Job `<release>-migrate` | migrations, as a hook before every install and upgrade |
| NetworkPolicy, one each | what each may talk to: its destinations in `networkPolicy`, DNS, and nothing else. The API and the builder never talk to each other |
| Service, ServiceAccounts | the API's service; no account token is mounted |
| Ingress, PodMonitor, PrometheusRule | when enabled |
| StatefulSet and Service `<release>-clamav` | with `malwareScan.clamav.deploy`: clamd and freshclam, with a volume for the signatures. Only the builder may reach it. See [Malware scanning](https://oci-sync.github.io/oci-sync/latest/guides/malware-scanning/) |

Every pod of OCI Sync meets the *restricted* Pod Security standard: it runs as user
65532, never as root, with a read-only root filesystem, no capabilities and the runtime's
default seccomp profile. The ClamAV image does not: it starts as root to own its volume,
and needs *baseline*.

**Scheduling** is inside the builder: sync rules run on their cron schedule from River's
periodic jobs, kept in PostgreSQL, and a missed run is caught up once. So there is no
CronJob, and no setting for one.
