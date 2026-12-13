---
title: Firewall allowlist
weight: 110
description: Every host the builder needs, and the connections inside your network.
---

Only the builder talks to the outside, and only over HTTPS. **Platform → Firewall
allowlist** lists every host it needs, why, and whether through the proxy. It follows
from the enabled registries and databases, and from what the builder really contacted.
Download it as CSV for the firewall team, or fetch it:

```sh
curl -H "Authorization: Bearer $TOKEN" https://oci-sync.corp.example/api/v1/platform/firewall.csv
```

A host is `observed` (contacted), `configured`, or `documented` (by the vendor). Content
delivery networks change: after adding a registry, test it with a sample repository, so
that its CDN hosts are observed before the first run.

With default sources and no registry added, the builder needs these on port 443:

| Host | For |
|---|---|
| `registry-1.docker.io`, `auth.docker.io`, `production.cloudfront.docker.com` | Trivy's databases and checks, and Docker Hub |
| `osv-vulnerabilities.storage.googleapis.com` | OSV |
| `nvd.nist.gov` | CVSS and CWE |
| `www.cisa.gov` | Known exploited vulnerabilities |
| `epss.empiricalsecurity.com` | EPSS |
| `repo1.maven.org` | Maven dependencies. Point `OCISYNC_MAVEN_URLS` at your mirror to drop it |

With [malware scanning]({{< relref "malware-scanning" >}}), freshclam needs
`database.clamav.net`, unless it uses a private mirror.

Typical registries add these. Vendors change them, so what is observed counts:

| Registry | Hosts |
|---|---|
| quay.io | `quay.io`, `cdn.quay.io`, `cdn01.quay.io` … `cdn06.quay.io` |
| ghcr.io | `ghcr.io`, `pkg-containers.githubusercontent.com` |
| registry.k8s.io | `registry.k8s.io`, and the region's `*.pkg.dev` and S3 hosts: see what is observed |
| gcr.io, Artifact Registry | the host itself, `storage.googleapis.com`, and `oauth2.googleapis.com` with a service account |
| ECR | the registry's host, `api.ecr.<region>.amazonaws.com`, `sts.<region>.amazonaws.com`, `prod-<region>-starport-layer-bucket.s3.<region>.amazonaws.com` |

## Inside your network

Connections inside your network are yours to open; the chart's NetworkPolicies need
their addresses:

| From | To | Port |
|---|---|---|
| ingress controller | api | 8443 |
| Prometheus | api, builder | 9090 |
| api, builder, migrate | PostgreSQL | 5432 |
| api | LDAP | 636 |
| builder | internal registry | 443 |
| builder | proxy | 3128 |
| builder (and the api, with `secretsProvider: vault`) | Vault | 8200 |
| builder | SMTP | 587 |
| builder | clamd | 3310 |
| builder | webhook receivers | through the proxy, unless `OCISYNC_WEBHOOKS_DIRECT` |

Names are resolved by the proxy where there is one. Direct connections never go to
link-local or metadata addresses, and to private addresses only where an administrator
allowed it. Nothing connects to the internal registry's clients, and the internal network
needs no way out.
