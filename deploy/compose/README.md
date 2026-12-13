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
| `clamav` | `malware` | clamd and freshclam, for [malware scanning](../../README.md#malware-scanning), with its signatures in `clamav-db` | the same, or yours: `CLAMD_ADDRESS` |
| `tool` | `tool` | one-off commands | the same |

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

**3. `.env`**, next to `compose.yaml`. Every variable has the evaluation value as
default, and every service outside has its switch:

```sh
COMPOSE_PROJECT_NAME=oci-sync
IMAGE=ghcr.io/oci-sync/oci-sync:X.Y.Z@sha256:...
STATE=/srv/oci-sync/state
APP_UID=...                                   # id -u oci-sync
APP_GID=...
API_LISTEN=0.0.0.0:443                        # where people reach it
REGISTRY_HOST=registry.internal
REGISTRY_USER=oci-sync
ADMIN_USERNAME=breakglass                     # the local account, for when the directory fails
ADMIN_PASSWORD_FILE=/state/admin.pw
LDAP_ENABLED=true
LDAP_URL=ldaps://ldap.corp.example
LDAP_BIND_DN=cn=oci-sync,ou=services,dc=corp,dc=example
LDAP_BASE_DN=ou=people,dc=corp,dc=example
LDAP_USER_FILTER=(&(objectClass=person)(uid=%s))
EMAIL_ENABLED=true
SMTP_HOST=smtp.corp.example
SMTP_PORT=587
SMTP_FROM=oci-sync@corp.example
WEBHOOKS_ENABLED=true
SIGNING_ENABLED=true
BAO_ADDR=https://vault.corp.example:8200
PROXY_URL=http://proxy.corp.example:3128
DIRECT=false                                  # databases and Maven through the proxy
ATTESTATION_FORMATS=notation
CLAMD_ADDRESS=clamav:3310                     # clamav (--profile malware) or your clamd; then switch scanning on in Platform settings
```

Any other setting of the [configuration](../../README.md#configuration) goes into a
`compose.override.yaml` next to it, under `services: {builder: {environment: ...}}`.

**4. The files in `STATE`**, owned by that user, mode 600, and an empty `done`, so that
`init` leaves them as they are:

| File | What |
|---|---|
| `pg.pw` | for the bundled PostgreSQL: the owner's password (mode 644: PostgreSQL reads it) |
| `app.pw` | the password `migrate` gives the role `oci_sync`, the one in `app.url` |
| `admin.pw` | the local administrator's password, 16 characters or more |
| `owner.url`, `app.url` | `postgres://owner:...@postgres:5432/ocisync` and `postgres://oci_sync:...@postgres:5432/ocisync`, or your own database |
| `hpke.pub`, `hpke.key` | the two halves that `docker compose run --rm tool keygen` prints |
| `api.pem`, `api.key` | the API's certificate, from your CA |
| `ca.pem` | the CAs of your registry, directory, mail and OpenBao |
| `ldap.pw` | the bind password |
| `zot.pw` | the password of `REGISTRY_USER` (the name comes from the test registry) |
| `openbao-agent.hcl`, `openbao-role-id`, `openbao-secret-id` | the agent's configuration, as `dev.sh` writes it, and an AppRole that may only `update` `transit/sign/*` |

**5. Start it.**

```sh
docker compose --profile signing up -d postgres openbao-agent api builder
```

Name the services: Zot and the development OpenBao are not started. With malware
scanning, add `--profile malware` and `clamav`; air-gapped, its private mirror goes in
`clamav.env` (see [Enable it](../../README.md#enable-it)). With your own
database, run `docker compose run --rm --no-deps migrate` first, then leave `postgres`
out and add `--no-deps`. Without a key service, leave `openbao-agent` out and set
`SIGNING_ENABLED=false`.

**From an earlier version**, a key service, mail, webhooks and LDAP each need their
switch now: without `SIGNING_ENABLED=true`, a builder with `BAO_ADDR` stops with a
message that says so.

**Backups**: `docker compose exec postgres pg_dump -U owner ocisync`, and the files in
`STATE` other than `builder-data`, which holds only the cache. **Upgrades**: change
`IMAGE`, then `docker compose run --rm migrate` and `docker compose up -d` for the same
services. More in [Backup, upgrade, recovery](../../README.md#backup-upgrade-recovery).
