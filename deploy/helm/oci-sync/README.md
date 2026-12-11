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

`quickstart.sh` starts what OCI Sync needs in the namespace `oci-sync`: PostgreSQL,
Zot as the internal registry and an LDAP directory, from
[services.yaml](../quickstart/services.yaml). It makes their certificates, passwords and
keys in `deploy/helm/quickstart/state`, installs this chart with
[the quickstart's values](../quickstart/values.yaml), and prints the passwords. Their
data is gone when a pod restarts, and the builder wants 2 GB of memory and a 50 GB
volume. **None of it is for production.**

It runs `ghcr.io/oci-sync/oci-sync:main`. To run this checkout instead:

```sh
docker build --target oci-sync -t oci-sync:dev .
kind load docker-image oci-sync:dev
IMAGE=oci-sync:dev deploy/helm/quickstart/quickstart.sh up
```

Then, at https://localhost:8443 (its CA: `deploy/helm/quickstart/state/ca.pem`):

1. Sign in as `breakglass`. Under Platform → Signing and trust, **turn signing off**:
   the quickstart has no key service.
2. Platform → Source registries: add `docker.io`, without sign-in, direct.
3. Platform → Projects: create a project with `olivia` as owner and `rene` as its risk
   manager.
4. Sign in as `olivia`, allow the registry in the project's settings, and create a sync
   rule, for example `library/alpine` with tags `^3\.20$`.

The builder first downloads about 4 GB of vulnerability databases; the first scan waits
for them. `quickstart.sh down` removes everything but the builder's volume.

## Installing

For a real cluster, [the README's installation](../../../README.md#install) has every
step: the database roles, the image, the Secrets, the values and the first sign-in. The
least the chart needs, with Secrets of the default names (`oci-sync-migrate`,
`oci-sync-api`, `oci-sync-builder`, and `oci-sync-tls` for TLS):

```yaml
registryHost: registry.internal
ldap:
  url: ldaps://ldap.corp.example
  bindDN: cn=oci-sync,ou=services,dc=corp,dc=example
  baseDN: ou=people,dc=corp,dc=example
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

## What it deploys

| Object | What |
|---|---|
| Deployment `<release>-api` | the web interface and API, two replicas, with a PodDisruptionBudget |
| StatefulSet `<release>-builder` | the one builder, with its volume for the cache and databases |
| Job `<release>-migrate` | migrations, as a hook before every install and upgrade |
| NetworkPolicy, one each | what each may talk to: its destinations in `networkPolicy`, DNS, and nothing else. The API and the builder never talk to each other |
| Service, ServiceAccounts | the API's service; no account token is mounted |
| Ingress, PodMonitor, PrometheusRule | when enabled |

Every pod meets the *restricted* Pod Security standard: it runs as user 65532, never as
root, with a read-only root filesystem, no capabilities and the runtime's default
seccomp profile.

**Scheduling** is inside the builder: sync rules run on their cron schedule from River's
periodic jobs, kept in PostgreSQL, and a missed run is caught up once. So there is no
CronJob, and no setting for one.
