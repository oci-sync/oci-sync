---
title: OCI Sync in 5 minutes
linkTitle: 5-minute trial
weight: 10
description: The minimal setup, with Docker Compose. Every service outside is off.
---

The minimal setup: OCI Sync, PostgreSQL and a [Zot](https://zotregistry.dev) registry as
the internal one, nothing else. It needs Docker with Compose v2.

```sh
git clone https://github.com/oci-sync/oci-sync && cd oci-sync/deploy/compose
docker compose up -d                     # builds the image the first time
docker compose logs api | grep password  # the administrator's password, shown once
```

Sign in at `https://localhost:8443` as `admin` (the certificate is the stack's own:
`docker compose cp api:/state/ca.pem .`). Then:

1. Platform → Source registries: add `docker.io`.
2. Platform → Projects: create a project.
3. In the project's settings, allow the registry.
4. Create a sync rule, for example `library/alpine` with tags `^3\.20$`.

The first scan waits for about 4 GB of vulnerability databases. What passes the gate is
pushed to the Zot at `localhost:5000`, with its SBOM, VEX and admission attestation.
[Create a project]({{< relref "/guides/projects" >}}) and
[Sync rules]({{< relref "/guides/sync-rules" >}}) go further.

## Evaluation mode

Every service outside is switched off. Nothing is signed, so a cluster cannot verify what
was admitted, and the interface says so on every page; the administrator is the only
account, and decides alone. Each [switch]({{< relref "/concepts/switches" >}}) says what
it needs.

Signing can be turned on later without a migration. `init` made a key file for testing,
in `/state/signing`:

```sh
SIGNING_ENABLED=true SIGN_KEY_DIR=/state/signing docker compose up -d builder
docker compose cp api:/state/signing/evaluation-chain.pem .
```

Under Platform → Signing and trust, add a key: source *Key file*, reference
`evaluation.key`, the chain from `evaluation-chain.pem`, activated. Then a
[backfill]({{< relref "/guides/signing-backfill" >}}) signs what was admitted meanwhile.

`docker compose down` stops it, `docker compose down -v` also deletes the database, the
registry and the state.

## Next

* A production setup: [on Kubernetes]({{< relref "helm" >}}) with the chart, or
  [on one Docker host]({{< relref "compose" >}}).
* On a test cluster, `deploy/helm/quickstart/quickstart.sh up` is the same minimal setup
  with the chart: see [Helm]({{< relref "helm#on-a-test-cluster" >}}).
* For development, with an upstream registry, a directory, a mailbox and OpenBao:
  `deploy/compose/dev.sh up`, explained in {{< repo "deploy/compose/README.md" >}}.
