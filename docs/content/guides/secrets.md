---
title: Secrets
weight: 70
description: Where OCI Sync's own secrets come from, and how registry credentials are encrypted. With OpenBao, and with Delinea through the External Secrets Operator.
---

OCI Sync has two kinds of secrets:

* **Its own**: the database URLs, the directory's bind password, the break-glass
  password, the registry account that pushes, and the HPKE keys. They are never values of
  the chart: they come from Kubernetes Secrets you create, mounted as files
  (`OCISYNC_X_FILE`). This page shows how to have them made from OpenBao, Vault or
  Delinea.
* **Registry credentials** that people enter in the interface: passwords of source
  registries, webhook secrets. They are encrypted before they are stored, and only the
  builder can decrypt them.

## The chart's Secrets

| Secret | Keys | Read by |
|---|---|---|
| `oci-sync-migrate` | `DATABASE_URL`, of the owner | the migrations, before every install and upgrade |
| `oci-sync-api` | `DATABASE_URL`, `HPKE_PUBLIC_KEY`, and as listed in `api.secretKeys`: `LDAP_BIND_PASSWORD`, `ADMIN_PASSWORD` | the API |
| `oci-sync-builder` | `DATABASE_URL`, `REGISTRY_USER`, `REGISTRY_PASSWORD`, `HPKE_PRIVATE_KEY`, as listed in `builder.secretKeys` | the builder |

[Install on Kubernetes]({{< relref "/getting-started/helm#3-secrets" >}}) creates them by
hand. The [External Secrets Operator](https://external-secrets.io) (ESO) can make them
from a secrets manager instead, and keep them current: each example below makes the same
three Secrets, with the keys of the
[production values]({{< relref "/getting-started/helm#4-values" >}}). Apply it before
`helm install`: the migrations run first, and need `oci-sync-migrate`. Each needs ESO
1.0 or later (`external-secrets.io/v1`), and gives ESO read access to OCI Sync's secrets
and nothing else.

OCI Sync reads its files at start: after a Secret changes, restart what reads it. The
signing token is the exception: it is read again for every signature, so whatever keeps
it fresh, such as the OpenBao Agent, needs no restart.

### OpenBao or Vault

From the key/value engine, version 2. ESO signs in with its Kubernetes service account;
the role `oci-sync-eso` may read `secret/data/oci-sync/*`.

{{< include file="deploy/helm/examples/external-secrets-openbao.yaml" >}}

### Delinea Secret Server

Delinea Secret Server, on premises or in the cloud, or the Delinea Platform, with ESO's
`secretserver` provider. Each secret is named by its folder path; `property` is the slug
of a field of its template. The application account in `secret-server-credentials` may
only read the folder `/oci-sync`.

{{< include file="deploy/helm/examples/external-secrets-secret-server.yaml" >}}

### Delinea DevOps Secrets Vault

Delinea DevOps Secrets Vault (DSV), with ESO's `delinea` provider. DSV secrets are JSON
objects: `key` is the secret's path, `property` a field of its data. The client whose
secret is in `dsv-client` has a role that may only read `oci-sync:*`. `tld` is the
region of the tenant: leave it out in the US.

{{< include file="deploy/helm/examples/external-secrets-dsv.yaml" >}}

## Registry credentials

How they are encrypted is `secretsProvider` in the chart, `OCISYNC_SECRETS_PROVIDER`
otherwise:

| Provider | How | The API has | The builder has |
|---|---|---|---|
| `hpke`, the default | HPKE, with a key pair that `oci-sync keygen` makes | the public half, `HPKE_PUBLIC_KEY` | the private half, `HPKE_PRIVATE_KEY` |
| `vault` | OpenBao or Vault transit: the API encrypts, the builder decrypts | a token that may `encrypt` | a token that may `decrypt` |
| `awskms` | AWS KMS | the right to encrypt | the right to decrypt |

With `hpke`, the private half is a secret like the others: keep it in your secrets
manager, and give it to the builder only. The API refuses to start with it. With
OpenBao or Vault transit, no key is in a Secret at all:

```yaml
secretsProvider: vault
vault: {addr: "https://vault.corp.example:8200", tokenPath: /vault/secrets/token}
```

The transit key is `oci-sync` under the mount `transit`, unless `OCISYNC_VAULT_KEY` and
`OCISYNC_VAULT_MOUNT` say otherwise. Rotating it there keeps old ciphertexts readable;
rotating the HPKE pair does not: see [Key rotation]({{< relref "/security/key-rotation" >}}).
