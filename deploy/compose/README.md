# OCI Sync with Docker Compose

The same image as [the Helm chart](../helm/oci-sync/README.md), on one Docker host. Only
the configuration differs. This directory serves two purposes:

* **A development stack**, with everything OCI Sync talks to: PostgreSQL, Zot as the
  internal registry, a second Zot as an upstream to try things with, an LDAP directory
  and a mailbox. OpenBao and its agent, the key service, come with `--profile signing`.
* **A production baseline**: the same `compose.yaml`, with your own registry, directory,
  mail and key service in `.env`. See [In production](#in-production).

## Getting started

Needs Docker with Compose v2 and BuildKit, and `openssl`.

```sh
cd deploy/compose
IMAGE=ghcr.io/oci-sync/oci-sync:main ./dev.sh up   # or ./dev.sh up to build this checkout
```

It prints the address, https://localhost:8443, and the passwords. Its CA is
`state/ca.pem`. Then, in the browser:

1. Sign in as `breakglass`. Under Platform → Signing and trust, **turn signing off**:
   there is no key service in this stack (see [Signing](#signing)).
2. Platform → Source registries: add `upstream.test:5000`, without sign-in, direct, with
   private addresses allowed and the CA of `state/ca.pem`.
3. Platform → Projects: create a project with `olivia` as owner and `rene` as its risk
   manager.
4. Sign in as `olivia`, allow the registry in the project's settings, and create a sync
   rule. To have something to sync, copy an image there, for example
   `oras copy --to-ca-file state/ca.pem docker.io/library/alpine:3.20 localhost:5001/library/alpine:3.20`.

The builder first downloads about 4 GB of vulnerability databases; the first scan waits
for them. `./dev.sh down` stops everything, `./dev.sh destroy` also deletes the
database and registries.

Certificates, keys and passwords are made on the first start, in `state/`. They are for
development. Only your user can read that directory.

## Signing

```sh
./dev.sh up signing
```

starts the stack with `--profile signing`: OpenBao with its transit engine, and the
OpenBao Agent. OpenBao keeps its storage in `state/openbao-data` and unseals itself, so
its key survives a restart. The agent signs in with an AppRole whose only right is to
sign, and keeps the builder's token fresh in `state/agent/token`. Add the key under
Platform → Signing and trust: `transit/dev@1`, with the chain in
`state/signing-chain.pem`.

## Services

| Service | Profile | What it is | In production |
|---|---|---|---|
| `postgres` | default | PostgreSQL 17 | yours, or this one with backups |
| `api`, `builder` | default | OCI Sync | the same |
| `zot` | default | internal registry, `zot.test:5000` | `REGISTRY_HOST` |
| `upstream` | default | a registry to sync from, `localhost:5001` | not started |
| `ldap` | default | a directory: olivia, dave, rita, rene, adam, audrey | `LDAP_URL` |
| `mail` | default | reads mail at http://localhost:8025 | `SMTP_HOST` |
| `openbao` | `signing` | key service | yours: `BAO_ADDR` |
| `openbao-agent` | `signing` | keeps the builder's token fresh | the same, signed in to yours |
| `tool`, `migrate` | `tool` | one-off commands | the same |

## In production

The baseline is one host running PostgreSQL, the API and the builder, with your
registry, directory, mail and OpenBao or Vault. It is a starting point, not high
availability: for that, use [the chart](../helm/oci-sync/README.md).

**1. The host.** Linux 6.7 or newer, so that the scanners are confined (see the
[requirements](../../README.md#requirements)), 24 GB of memory and 620 GB of disk with
the default cache. Create a user for OCI Sync, and a directory that only it can read:

```sh
sudo install -d -o oci-sync -g oci-sync -m 700 /srv/oci-sync/state
sudo install -d -o oci-sync -g oci-sync -m 700 /srv/oci-sync/state/builder-data /srv/oci-sync/state/agent
```

**2. The image**, by digest, verified as [the README shows](../../README.md#install).

**3. `.env`**, next to `compose.yaml`. Every variable has the development value as
default:

```sh
COMPOSE_PROJECT_NAME=oci-sync
IMAGE=ghcr.io/oci-sync/oci-sync:X.Y.Z@sha256:...
STATE=/srv/oci-sync/state
APP_UID=...                                   # id -u oci-sync
APP_GID=...
API_LISTEN=0.0.0.0:443                        # where people reach it
REGISTRY_HOST=registry.internal
REGISTRY_USER=oci-sync
LDAP_URL=ldaps://ldap.corp.example
LDAP_BIND_DN=cn=oci-sync,ou=services,dc=corp,dc=example
LDAP_BASE_DN=ou=people,dc=corp,dc=example
LDAP_USER_FILTER=(&(objectClass=person)(uid=%s))
SMTP_HOST=smtp.corp.example
SMTP_PORT=587
SMTP_FROM=oci-sync@corp.example
BAO_ADDR=https://vault.corp.example:8200
PROXY_URL=http://proxy.corp.example:3128
DIRECT=false                                  # databases and Maven through the proxy
ATTESTATION_FORMATS=notation
```

Any other setting of the [configuration](../../README.md#configuration) goes into a
`compose.override.yaml` next to it, under `services: {builder: {environment: ...}}`.

**4. The files in `STATE`**, owned by that user, mode 600:

| File | What |
|---|---|
| `pg.pw`, `initdb.sql` | for the bundled PostgreSQL: the owner's password, and `CREATE ROLE oci_sync LOGIN PASSWORD '...';` (mode 644: PostgreSQL reads them) |
| `owner.url`, `app.url` | `postgres://owner:...@postgres:5432/ocisync` and `postgres://oci_sync:...@postgres:5432/ocisync`, or your own database |
| `hpke.pub`, `hpke.key` | the two halves that `docker compose run --rm tool keygen` prints |
| `api.pem`, `api.key` | the API's certificate, from your CA |
| `ca.pem` | the CAs of your registry, directory, mail and OpenBao |
| `ldap.pw` | the bind password |
| `zot.pw` | the password of `REGISTRY_USER` (the name comes from the test registry) |
| `openbao-agent.hcl`, `openbao-role-id`, `openbao-secret-id` | the agent's configuration, as `dev.sh` writes it, and an AppRole that may only `update` `transit/sign/*` |

**5. Start it.**

```sh
docker compose run --rm migrate
docker compose run --rm -T --no-deps -e OCISYNC_DATABASE_URL_FILE=/state/app.url tool breakglass breakglass < breakglass-password
docker compose --profile signing up -d postgres openbao-agent api builder
```

Name the services: the test services and the development OpenBao are not started. With
your own database, leave `postgres` out and add `--no-deps`. Without a key service,
leave `openbao-agent` out and turn signing off.

**Backups**: `docker compose exec postgres pg_dump -U owner ocisync`, and the files in
`STATE` other than `builder-data`, which holds only the cache. **Upgrades**: change
`IMAGE`, then `docker compose run --rm migrate` and `docker compose up -d` for the same
services. More in [Backup, upgrade, recovery](../../README.md#backup-upgrade-recovery).
