<p align="center">
  <img src="web/public/favicon.svg" alt="OCI Sync logo" width="96" height="96">
</p>

<h1 align="center">OCI Sync</h1>

<p align="center"><strong>Keep your registry. Prove that every image passed your rules.</strong></p>

<p align="center">
  <a href="go.mod"><img alt="Go version" src="https://img.shields.io/github/go-mod/go-version/oci-sync/oci-sync"></a>
  <a href="https://oci-sync.github.io/oci-sync/"><img alt="Documentation" src="https://img.shields.io/badge/docs-oci--sync.github.io-0b6e8f"></a>
  <a href="https://github.com/oci-sync/oci-sync/actions/workflows/e2e-registries.yml"><img alt="Registries" src="https://github.com/oci-sync/oci-sync/actions/workflows/e2e-registries.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/oci-sync/oci-sync/actions/workflows/image-scan.yml"><img alt="Image scan" src="https://github.com/oci-sync/oci-sync/actions/workflows/image-scan.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/oci-sync/oci-sync/actions/workflows/docs.yml"><img alt="Docs" src="https://github.com/oci-sync/oci-sync/actions/workflows/docs.yml/badge.svg?branch=main"></a>
</p>

OCI Sync is a layer **in front of your registry**. It brings container images and Helm
charts from outside into the registry you already run, whether Harbor, Zot,
Distribution, GitLab, Quay, ECR, ACR or Google Artifact Registry, without replacing it
and without migrating anything. Nothing gets there unless it was scanned completely,
every Critical and High finding was accepted by a risk manager, and it was signed with
your key. Each image carries a signed attestation of that decision, which clusters can
require. The digest stays what it is upstream.

```mermaid
flowchart LR
  up["Upstream registries<br/>Docker Hub, Quay, GHCR, ..."]
  subgraph ocisync["OCI Sync"]
    api["api<br/>web interface, REST API"]
    b["builder<br/>scan, gate, sign"]
    pg[("PostgreSQL<br/>state, job queue")]
  end
  reg["Your registry<br/>Harbor, Zot, ECR, ..."]
  people["People"] -- HTTPS --> api
  up -- pull --> b
  b -- push --> reg
  api --> pg
  b --> pg
  k8s["Clusters"] -- "pull, verify the attestation" --> reg
```

## What it does

* **Gates every image.** A scan that is complete, with fresh vulnerability databases;
  every Critical and High finding accepted; the upstream vendor's signature, where a
  trust policy asks for one; and, if switched on, a [ClamAV](https://www.clamav.net)
  malware scan of every layer. What fails is never pushed, and the reason is recorded.
* **Separates duties.** Developers request risk acceptances; a risk manager who is not
  the requester decides, and a known exploited CVE needs two. Acceptances expire, and
  Critical residual risk is never accepted. Every decision is in the audit log.
* **Writes the evidence next to the image**, as OCI referrers: a CycloneDX SBOM (SPDX
  too, if asked), the scan reports, the accepted risks as OpenVEX, and an admission
  attestation that lists each gate and its result.
* **Signs with your key**, kept in OpenBao or Vault, AWS KMS, Azure Key Vault or a
  PKCS#11 HSM, where it never leaves: images with Notation, their attestations with
  Notation, cosign or both.
* **Lets clusters check it.** Ready-made policies for Kyverno, Ratify and `notation`
  admit only images that OCI Sync admitted. Attestations are short-lived, 30 days by
  default, so a revoked acceptance reaches the cluster when the last one expires.
* **Works with any OCI registry**, through the standard Distribution API only: nothing
  to migrate, and no lock-in.
* **Fits a locked-down network.** Only the builder talks to the outside, over HTTPS,
  through your proxy, with a firewall allowlist it keeps up to date. The scanners run
  without credentials in a confined child process. Prometheus metrics and alerts come
  with the chart.

## How it works

OCI Sync is one binary in several roles. The **api** serves the web interface and the
REST API, and cannot reach upstream registries. The **builder** pulls, scans, judges,
signs and pushes, on the schedule of each sync rule. **PostgreSQL** holds the state and
the job queue. [Architecture](https://oci-sync.github.io/oci-sync/latest/concepts/architecture/)
and [Gates](https://oci-sync.github.io/oci-sync/latest/concepts/gates/) explain it in
detail.

## Try it in 5 minutes

> [!WARNING]
> **A demo, not an installation.** This runs OCI Sync in evaluation mode on your own
> machine, to see what it does. Do not use it for production: nothing is signed, so
> clusters cannot verify what was admitted; the administrator is the only account and
> accepts their own risks, so there is no separation of duties; and the registry is a
> test Zot with a self-signed certificate. For a real installation, see
> [Install](#install).

OCI Sync, PostgreSQL and a [Zot](https://zotregistry.dev) registry as the internal one,
nothing else. It needs Docker with Compose v2.

```sh
# 1. Get the code.
git clone https://github.com/oci-sync/oci-sync
cd oci-sync/deploy/compose

# 2. Start OCI Sync, PostgreSQL and Zot in the background.
#    The first time, this builds the image: allow a few minutes. It also
#    creates the demo's certificates, keys and passwords, in the Docker volume "state".
docker compose up -d

# 3. Check that api, builder, postgres and zot are running.
#    init and migrate run once at the start, then stop: that is expected.
docker compose ps

# 4. Print the administrator's password. It is shown only at the first start.
#    If nothing is printed, wait a few seconds and run it again.
docker compose logs api | grep -o '"password":"[^"]*"'
```

Open `https://localhost:8443` and sign in as `admin` with that password. The browser
warns about the certificate: it is the demo's own, and
`docker compose cp api:/state/ca.pem .` gives you its CA to trust. Then:

1. Platform → Source registries: add `docker.io`.
2. Platform → Projects: create a project.
3. In the project's settings, allow the registry.
4. Create a sync rule, for example `library/alpine` with tags `^3\.20$`.

The first scan waits for about 4 GB of vulnerability databases. What passes the gate is
pushed to the Zot at `localhost:5000`, with its SBOM, VEX and admission attestation.
`docker compose down` stops everything; add `-v` to delete its data too.

[The 5-minute trial](https://oci-sync.github.io/oci-sync/latest/getting-started/try/) says
more about evaluation mode, and how to turn signing on in it.

## Install

| Target | For | Guide |
|---|---|---|
| Kubernetes, with the Helm chart | Production, the recommended target | [Install with Helm](https://oci-sync.github.io/oci-sync/latest/getting-started/helm/) |
| One Docker host, with Compose | Smaller installations | [Install with Docker Compose](https://oci-sync.github.io/oci-sync/latest/getting-started/compose/) |

Both run the same image. You bring PostgreSQL 17, your registry, and, to sign, a key
service. The [requirements](https://oci-sync.github.io/oci-sync/latest/getting-started/#requirements)
list everything.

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

Contributions are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) explains how to build and
test, and asks that a change users can see updates the documentation with it.

## Security

Report vulnerabilities privately, as [SECURITY.md](SECURITY.md) says. To verify OCI
Sync's own images and chart before you run them, see
[Verify OCI Sync's images](https://oci-sync.github.io/oci-sync/latest/security/verify-images/).

## License

OCI Sync is licensed under the [Apache License 2.0](LICENSE).
