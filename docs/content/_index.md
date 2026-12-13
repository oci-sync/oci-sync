---
title: OCI Sync
linkTitle: Documentation
description: Keep your registry. Prove that every image passed your rules.
---

OCI Sync is a layer **in front of your registry**. It brings container images and Helm
charts from outside into the registry you already run, whether Harbor, Zot,
Distribution, GitLab, Quay, ECR, ACR or Google Artifact Registry, without replacing it
and without migrating anything. Nothing gets there unless it was scanned completely,
every Critical and High finding was accepted by a risk manager, and it was signed with
your key. Each image carries a signed
[admission attestation]({{< relref "/concepts/admission-attestation" >}}) of that
decision, which clusters can require. The digest stays what it is upstream.

```mermaid
flowchart LR
  up["Upstream registries"] -- pull --> b["builder<br/>scan, gate, sign"]
  b -- push --> reg["your registry"]
  people["People"] -- HTTPS --> api["api"]
  api --> pg[("PostgreSQL")]
  b --> pg
  k8s["Clusters"] -- "verify the attestation" --> reg
```

Where to start:

* **Trying it**: [OCI Sync in 5 minutes]({{< relref "/getting-started/try" >}}), with
  Docker Compose.
* **Installing it**: on [Kubernetes]({{< relref "/getting-started/helm" >}}) with the
  chart, or on [one Docker host]({{< relref "/getting-started/compose" >}}).
* **Doing something with it**: the [guides]({{< relref "/guides" >}}), from a first
  project to verification in production.
* **Understanding it**: the [concepts]({{< relref "/concepts" >}}), and why it works
  this way in the {{< repo "docs/design.md" "design record" >}}.
* **Looking something up**: the [reference]({{< relref "/reference" >}}): configuration,
  API, attestation format, metrics.
