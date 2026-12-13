---
title: Install on Kubernetes
linkTitle: Helm
weight: 20
description: Install OCI Sync with its Helm chart, for production.
---

The chart deploys the API, the builder and the migrations, each with a NetworkPolicy
that lets it reach what it needs and nothing else. Every pod of OCI Sync meets the
*restricted* Pod Security standard.

## On a test cluster

On a cluster such as [kind](https://kind.sigs.k8s.io), with `kubectl`, `helm`, `docker`
and `openssl`, the quickstart is the minimal evaluation, like the
[5-minute trial]({{< relref "try" >}}): PostgreSQL and Zot in the namespace `oci-sync`,
and the chart with `values-minimal.yaml`. **None of it is for production.**

```sh
kind create cluster
deploy/helm/quickstart/quickstart.sh up
kubectl -n oci-sync port-forward svc/oci-sync-api 8443:443
```

{{< include file="deploy/helm/oci-sync/values-minimal.yaml" >}}

{{< repo "deploy/helm/oci-sync/README.md" "The chart's README" >}} says more about the
quickstart, and what the chart deploys.

## 1. Database

As a superuser:

```sql
CREATE ROLE oci_sync_owner LOGIN PASSWORD '...';
CREATE ROLE oci_sync LOGIN PASSWORD '...';
CREATE DATABASE ocisync OWNER oci_sync_owner;
```

## 2. Image

Each release publishes `ghcr.io/oci-sync/oci-sync:<version>` (amd64 and arm64) and the
chart, `oci://ghcr.io/oci-sync/charts/oci-sync`. The packaged chart already pins the
image's digest. To use your own registry, copy the image there and set its repository
and digest in the values. Every commit on `main` also publishes
`ghcr.io/oci-sync/oci-sync:main` and `:sha-<commit>`, to try changes before a release.
They have no chart, are not rescanned, and are deleted after 30 days.

Verify the image and the chart before you install them:
[Verify OCI Sync's images]({{< relref "/security/verify-images" >}}).

## 3. Secrets

Registry credentials are encrypted before they are stored. With the default provider,
only the builder can decrypt them: the API gets the public half.

```sh
oci-sync keygen > keys     # prints both halves; keep the private one in your vault
kubectl create namespace oci-sync
kubectl label namespace oci-sync pod-security.kubernetes.io/enforce=restricted
DB='db.internal:5432/ocisync?sslmode=verify-full'
kubectl -n oci-sync create secret generic oci-sync-migrate --from-literal=DATABASE_URL="postgres://oci_sync_owner:...@$DB"
kubectl -n oci-sync create secret generic oci-sync-api --from-literal=DATABASE_URL="postgres://oci_sync:...@$DB" \
  --from-literal=LDAP_BIND_PASSWORD=... --from-literal=HPKE_PUBLIC_KEY=... --from-literal=ADMIN_PASSWORD="$(cat password-file)"
kubectl -n oci-sync create secret generic oci-sync-builder --from-literal=DATABASE_URL="postgres://oci_sync:...@$DB" \
  --from-literal=REGISTRY_USER=... --from-literal=REGISTRY_PASSWORD=... --from-literal=HPKE_PRIVATE_KEY=...
kubectl -n oci-sync create secret tls oci-sync-tls --cert=tls.crt --key=tls.key
kubectl -n oci-sync create configmap corp-ca --from-file=root.pem   # your enterprise root CA
```

Every connection trusts the root CAs of `root.pem` besides the system's: see
[Enterprise CA]({{< relref "/guides/enterprise-ca" >}}).

To have these Secrets made from OpenBao, Vault or Delinea instead, see
[Secrets]({{< relref "/guides/secrets" >}}).

## 4. Values

Every value is explained in {{< repo "deploy/helm/oci-sync/values.yaml" >}}, and the
schema refuses a typo. A switch that is on without what it needs, or a service's values
without its switch, are refused before anything is installed. For production, with a
directory, signing with Vault or OpenBao, the corporate proxy and NetworkPolicies that
name each destination:

{{< include file="deploy/helm/examples/production.yaml" >}}

```sh
helm install oci-sync oci://ghcr.io/oci-sync/charts/oci-sync --version <version> -n oci-sync -f values.yaml
```

From a checkout instead: `helm install oci-sync deploy/helm/oci-sync ...`.

Migrations run first, as a job. If the namespace already denies all traffic, let that
job reach the database: its own policy comes with the rest of the chart.

## 5. First sign-in

The API makes the local account at its first start, `breakglass` here, with the
password `ADMIN_PASSWORD`. Sign in with it, and give the platform admin role to someone
in the directory. Afterwards keep it for emergencies; every sign-in with it is audited.
Without `ADMIN_PASSWORD`, the API generates a password and logs it once. To set a new
one later:

```sh
kubectl -n oci-sync exec -i deploy/oci-sync-api -- /oci-sync breakglass breakglass < password-file
```

## 6. Set up

All in the interface: [a signing key]({{< relref "/guides/signing" >}}),
[source registries and projects]({{< relref "/guides/projects" >}}), and a risk manager
for each project. Then open the firewall for what the builder needs:
[Firewall allowlist]({{< relref "/guides/firewall" >}}).
