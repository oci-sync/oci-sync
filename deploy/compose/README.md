# OCI Sync with Docker Compose

The same image as [the Helm chart](../helm/oci-sync/README.md), on one Docker host. Only
the configuration differs. This directory serves three purposes:

* **A minimal evaluation**: `docker compose up` starts OCI Sync, PostgreSQL and Zot as
  the internal registry, and nothing else. See [Try it](#try-it).
* **A development stack**, with everything OCI Sync talks to: a second Zot as an
  upstream to try things with, an LDAP directory and a mailbox, and with signing
  OpenBao and its agent. See [Development](#development).
* **A production baseline**: the same `compose.yaml`, with your own registry, directory,
  mail and key service in `.env`. See [In production](#in-production).

## Try it

Needs Docker with Compose v2 and BuildKit.

```sh
cd deploy/compose
docker compose up -d                    # builds this checkout the first time
docker compose logs api | grep password  # the administrator's, shown once
```

Then sign in at https://localhost:8443 as `admin` (the certificate is the stack's own:
`docker compose cp api:/state/ca.pem .`). `IMAGE=ghcr.io/oci-sync/oci-sync:X.Y.Z`
uses a published image instead of building one.

What is off, and stays off until you switch it on:

| Switch | Off means | On needs |
|---|---|---|
| `SIGNING_ENABLED` | images and their SBOM, VEX and admission attestation are pushed unsigned, marked `"signed": false`; the interface shows a banner | a key service: `SIGN_KEY_DIR` or `BAO_ADDR` |
| `LDAP_ENABLED` | `admin` is the only account. It owns projects, and decides its own risk requests alone; the audit log marks each such decision | `LDAP_URL` and the rest of `LDAP_*` |
| `EMAIL_ENABLED` | no mail is sent | `SMTP_HOST`, `SMTP_FROM` |
| `WEBHOOKS_ENABLED` | project webhooks are not called | nothing |

A switch that is on but misses what it needs stops OCI Sync at startup and says what is
missing. A service that is switched off is never contacted.

To have something to sync, add a source registry under Platform → Source registries, for
example `docker.io`, create a project, allow the registry in its settings, and create a
sync rule. The builder first downloads about 4 GB of vulnerability databases; the first
scan waits for them.

**Turning signing on later** needs no migration. `init` made a key file for testing, in
`/state/signing`:

```sh
SIGNING_ENABLED=true SIGN_KEY_DIR=/state/signing docker compose up -d builder
docker compose cp api:/state/signing/evaluation-chain.pem .
```

Under Platform → Signing and trust, add a key: source *Key file*, reference
`evaluation.key`, the chain from `evaluation-chain.pem`, activated. Then **Start
backfill** signs, by digest, everything that was admitted unsigned, and issues its
attestations again, signed: nothing is pulled or scanned again. The same works for a
change of key service or certificate later: new signatures are added, old ones stay as
long as their key is kept. Clusters trust `/state/signing/evaluation-ca.pem`. Put the
same variables in `.env` so that they hold at the next `docker compose up`.

`docker compose down` stops it, `docker compose down -v` also deletes the database,
the registry and the state.

## Development

Needs `openssl` as well.

```sh
cd deploy/compose
./dev.sh up              # or ./dev.sh up signing, with OpenBao
```

It prints the address, https://localhost:8443, and the passwords. Everything is in
`state/`, readable only by your user; its CA is `state/ca.pem`. LDAP and mail are on;
the administrator is `breakglass`. Then, in the browser:

1. Platform → Source registries: add `upstream.test:5000`, without sign-in, direct, with
   private addresses allowed and the CA of `state/ca.pem`.
2. Platform → Projects: create a project with `olivia` as owner and `rene` as its risk
   manager.
3. Sign in as `olivia`, allow the registry in the project's settings, and create a sync
   rule. To have something to sync, copy an image there, for example
   `oras copy --to-ca-file state/ca.pem docker.io/library/alpine:3.20 localhost:5001/library/alpine:3.20`.

`./dev.sh down` stops everything, `./dev.sh destroy` also deletes the database and
registries. `./dev.sh env` prints the variables it sets.

`./dev.sh up signing` turns signing on and starts `--profile signing`: OpenBao with its
transit engine, and the OpenBao Agent. OpenBao keeps its storage in
`state/openbao-data` and unseals itself, so its key survives a restart. The agent signs
in with an AppRole whose only right is to sign, and keeps the builder's token fresh in
`state/agent/token`. Add the key under Platform → Signing and trust: `transit/dev@1`,
with the chain in `state/signing-chain.pem`.

## Services

| Service | Profile | What it is | In production |
|---|---|---|---|
| `init` | default | makes certificates, keys and passwords, once | your own files, and `STATE/done` |
| `postgres` | default | PostgreSQL 17 | yours, or this one with backups |
| `migrate` | default | applies migrations, creates the application role | the same |
| `api`, `builder` | default | OCI Sync | the same |
| `zot` | default | internal registry, `zot.test:5000` | `REGISTRY_HOST` |
| `upstream` | `dev` | a registry to sync from, `localhost:5001` | not started |
| `ldap` | `dev` | a directory: olivia, dave, rita, rene, adam, audrey | `LDAP_URL` |
| `mail` | `dev` | reads mail at http://localhost:8025 | `SMTP_HOST` |
| `openbao` | `signing` | key service | yours: `BAO_ADDR` |
| `openbao-agent` | `signing` | keeps the builder's token fresh | the same, signed in to yours |
| `clamav` | `malware` | clamd and freshclam, for [malware scanning](https://oci-sync.github.io/oci-sync/latest/guides/malware-scanning/), with its signatures in `clamav-db` | the same, or yours: `CLAMD_ADDRESS` |
| `tool` | `tool` | one-off commands | the same |

## In production

The baseline is one host running PostgreSQL, the API and the builder, with your
registry, directory, mail and OpenBao or Vault. It is a starting point, not high
availability: for that, use [the chart](../helm/oci-sync/README.md).

[Install with Docker Compose](https://oci-sync.github.io/oci-sync/latest/getting-started/compose/) has every step: the host,
the image, the files in `STATE`, and the services to start. Its `.env` is
[production.env](production.env): copy it to `.env`, next to `compose.yaml`, and
change every value. Every variable has the evaluation value as default, and every
service outside has its switch.

**From an earlier version**, a key service, mail, webhooks and LDAP each need their
switch now: without `SIGNING_ENABLED=true`, a builder with `BAO_ADDR` stops with a
message that says so.
