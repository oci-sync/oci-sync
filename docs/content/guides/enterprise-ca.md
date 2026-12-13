---
title: Enterprise CA
weight: 75
description: Trust your organization's root CA on every connection, from one file.
---

Services inside an enterprise usually have certificates from its own CA, and a proxy that
inspects TLS presents certificates of its own. Give OCI Sync that root CA once, and every
connection trusts it, besides the CAs of the system:

| From | To |
|---|---|
| API, builder and migrations | PostgreSQL, with `sslmode=verify-full` or `verify-ca` |
| API and builder | Vault or OpenBao, or AWS KMS, for [registry credentials]({{< relref "secrets" >}}) |
| API | the directory (LDAP) |
| Builder | the internal registry, source registries, the corporate proxy, vulnerability database mirrors, Maven mirrors, the key service for [signing]({{< relref "signing" >}}), SMTP, webhooks |

The file is PEM, with one certificate or more: several roots, or a root and its
intermediates. OCI Sync reads it at startup and logs how many it trusts. It refuses to
start if the file holds anything else, such as a private key, or no certificate at all.

## With Helm

Put the file in the ConfigMap that holds your CAs, and name its key in `ca.roots`:

```sh
kubectl -n oci-sync create configmap corp-ca --from-file=root.pem
```

```yaml
ca: {configMap: corp-ca, roots: root.pem}
```

The chart mounts it in the API, the builder and the migration job, and sets
`OCISYNC_CA_FILE`. The [production values]({{< relref "/getting-started/helm#4-values" >}})
do exactly this.

## With Docker Compose

Put the file in the `STATE` directory, owned by OCI Sync's user, and set `CA_FILE` in
`.env`:

```sh
CA_FILE=/state/ca.pem
```

The [production `.env`]({{< relref "/getting-started/compose#3-env" >}}) has it.

## A CA for one service

A service whose certificate comes from another CA can be given that one alone, for example
`ca.ldap` in the chart (`OCISYNC_LDAP_CA_FILE`), or *Custom CA* on a source registry in
Platform → Source registries. That CA then **replaces** both the system's and the
enterprise ones for that service: nothing else is trusted for it. For PostgreSQL,
`sslrootcert` in the database URL does the same. Every such setting is in the
[configuration reference]({{< relref "/reference/configuration" >}}).

## What it does not cover

* **clamd** is reached over plain TCP, without TLS: keep it next to the builder, as the
  chart and Compose do.
* **The OpenBao agent** of Compose's `signing` profile is a program of its own: it reads
  `/state/ca.pem` (`BAO_CACERT`).
* **Browsers** trust the API's certificate through your organization's own means.
* **Upstream signatures** are checked against the CAs and keys of each
  [trust policy]({{< relref "/concepts/gates" >}}), never against these.
