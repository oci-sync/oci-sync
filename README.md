# OCI Sync

**Keep your registry. Prove that every image passed your rules.**

OCI Sync is a layer **in front of your registry**. It brings container images and Helm
charts from outside into the registry you already run, whether Harbor, Zot,
Distribution, GitLab, Quay, ECR, ACR or Google Artifact Registry, without replacing it
and without migrating anything. Nothing gets there unless it was scanned completely,
every Critical and High finding was accepted by a risk manager, and it was signed with
your key. Each image carries a signed attestation of that decision, which clusters can
require. The digest stays what it is upstream.

```text
upstream registries ──pull──▶ builder: scan ▶ gate ▶ sign ──push──▶ registry.internal
                                 │
     people ──HTTPS──▶ api ── PostgreSQL
```

## Try it in 5 minutes

OCI Sync, PostgreSQL and a [Zot](https://zotregistry.dev) registry as the internal one,
nothing else. It needs Docker with Compose v2.

```sh
git clone https://github.com/oci-sync/oci-sync && cd oci-sync/deploy/compose
docker compose up -d                     # builds the image the first time
docker compose logs api | grep password  # the administrator's password, shown once
```

Sign in at `https://localhost:8443` as `admin`. Add `docker.io` under Platform → Source
registries, create a project, allow the registry in its settings, and create a sync
rule, for example `library/alpine` with tags `^3\.20$`. The first scan waits for about
4 GB of vulnerability databases. What passes the gate is pushed to the Zot at
`localhost:5000`, with its SBOM, VEX and admission attestation.

This is evaluation mode: every service outside is switched off, and nothing is signed.
[The 5-minute trial](https://oci-sync.github.io/oci-sync/latest/getting-started/try/) says
what that means, and how to go further.

## Documentation

**<https://oci-sync.github.io/oci-sync/>**, one version per release, and `dev` for
`main`:

* [Getting started](https://oci-sync.github.io/oci-sync/latest/getting-started/): requirements,
  and installation with [Helm](https://oci-sync.github.io/oci-sync/latest/getting-started/helm/)
  or [Docker Compose](https://oci-sync.github.io/oci-sync/latest/getting-started/compose/)
* [Guides](https://oci-sync.github.io/oci-sync/latest/guides/): projects, sync rules, risk
  acceptance, malware scanning, signing, secrets, verification with Kyverno, operations
* [Concepts](https://oci-sync.github.io/oci-sync/latest/concepts/): architecture, gates,
  admission attestation, VEX, roles, registries
* [Reference](https://oci-sync.github.io/oci-sync/latest/reference/): configuration, API,
  attestation format, metrics
* [Security](https://oci-sync.github.io/oci-sync/latest/security/): verifying OCI Sync's own
  images, key rotation

The documentation is written in [docs/](docs/content), next to the code; why OCI Sync
works the way it does is in [docs/design.md](docs/design.md). Ready-made rules and
policies are in [examples/](examples/).

## Roadmap

* **OIDC sign-in**, next to LDAP. Its switch, `auth.oidc.enabled`, is reserved and
  refuses `true` until then.
* **Dependency-Track**: send each admitted image's CycloneDX SBOM and VEX to it. Its
  switch, `dependencyTrack.enabled`, is reserved the same way.
* **Notation plugins** for key services beyond OpenBao and Vault, AWS KMS, Azure Key
  Vault and PKCS#11.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md): every commit is signed off (DCO), and a change
that users can see updates the documentation with it. Report vulnerabilities as
[SECURITY.md](SECURITY.md) says. OCI Sync is licensed under the
[Apache License 2.0](LICENSE).
