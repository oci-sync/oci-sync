---
title: Install on one Docker host
linkTitle: Docker Compose
weight: 30
description: The Compose production baseline, with your own registry, directory, mail and key service.
---

The baseline is one host running PostgreSQL, the API and the builder, with your
registry, directory, mail and OpenBao or Vault. It is a starting point, not high
availability: for that, use [the chart]({{< relref "helm" >}}). It is the same
`compose.yaml` as the [5-minute trial]({{< relref "try" >}}), with every address outside
set in `.env`.

## 1. The host

Linux 6.7 or newer, so that the scanners are confined (see the
[requirements]({{< relref "/getting-started" >}})), 24 GB of memory and 620 GB of disk
with the default cache. Create a user for OCI Sync, and a directory that only it can read:

```sh
sudo install -d -o oci-sync -g oci-sync -m 700 /srv/oci-sync/state
sudo install -d -o oci-sync -g oci-sync -m 700 /srv/oci-sync/state/builder-data /srv/oci-sync/state/agent
```

## 2. The image

By digest, [verified]({{< relref "/security/verify-images" >}}).

## 3. `.env`

Copy `production.env` to `.env`, next to `compose.yaml`, and change every value. Each
has the evaluation value as default, and every service outside has its
[switch]({{< relref "/concepts/switches" >}}):

{{< include file="deploy/compose/production.env" lang="shell" >}}

Any other setting of the [configuration]({{< relref "/reference/configuration" >}}) goes
into a `compose.override.yaml` next to it, under
`services: {builder: {environment: ...}}`.

## 4. The files in `STATE`

Owned by that user, mode 600, and an empty `done`, so that `init` leaves them as they
are:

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

## 5. Start it

```sh
docker compose --profile signing up -d postgres openbao-agent api builder
```

Name the services: Zot and the development OpenBao are not started. With
[malware scanning]({{< relref "/guides/malware-scanning" >}}), add `--profile malware`
and `clamav`. With your own database, run `docker compose run --rm --no-deps migrate`
first, then leave `postgres` out and add `--no-deps`. Without a key service, leave
`openbao-agent` out and set `SIGNING_ENABLED=false`.

**From an earlier version**, a key service, mail, webhooks and LDAP each need their
switch now: without `SIGNING_ENABLED=true`, a builder with `BAO_ADDR` stops with a
message that says so.

**Backups**: `docker compose exec postgres pg_dump -U owner ocisync`, and the files in
`STATE` other than `builder-data`, which holds only the cache. **Upgrades**: change
`IMAGE`, then `docker compose run --rm migrate` and `docker compose up -d` for the same
services. More in [Backup and upgrade]({{< relref "/guides/backup-upgrade" >}}).

## The Compose file

{{< include file="deploy/compose/compose.yaml" >}}

Its services, and the development stack, are explained in
{{< repo "deploy/compose/README.md" >}}.
