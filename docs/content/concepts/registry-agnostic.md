---
title: Any registry
linkTitle: Registry-agnostic design
weight: 60
description: Why OCI Sync works in front of the registry you already run, and what it needs from it.
---

OCI Sync sits **in front of** your registry, whatever it is: Harbor, Zot, Distribution,
GitLab, Quay, ECR, ACR, Google Artifact Registry or any other that implements the
[OCI Distribution spec](https://github.com/opencontainers/distribution-spec). Every
registry operation goes through the standard API, never a product's own. So there is
nothing to migrate, and no lock-in: clusters keep pulling from the registry they pull
from today, and the image's digest stays what it is upstream.

Images are pushed to `registry.internal/<project>/<registry alias>/<repository>`, so
that `docker.io/x/y` and `quay.io/x/y` never collide.

## What it needs

* **Docker-format manifests kept as they are.** Converting them would change the digest
  (Zot: `"http": {"compat": ["docker2s2"]}`).
* **One account that can push**: a user and password, a token, or the builder's own AWS
  or Google identity (`OCISYNC_REGISTRY_AUTH`).
* **The namespaces**, where the registry needs them: one per OCI Sync project, and
  `oci-sync-db` for the vulnerability databases (a Harbor project, a GitLab group, ECR
  repositories).

The end-to-end tests run against Zot 2.1 and later, and Distribution 3.

## Referrers

SBOMs, reports, attestations and signatures are attached to an image as **referrers**.
With the OCI Referrers API (Harbor 2.11 and later, Zot), the registry lists them.
Without it (Distribution), they are listed in the `sha256-<digest>` tag that OCI 1.1
defines: an index that each writer reads, changes and writes back. The builder writes
one subject at a time, reads the list back after every write, and fails the push when
one is missing, so nothing is tagged without its referrers. What it cannot stop is
another tool rewriting the same tag at the same moment. So, without the Referrers API:

* tag immutability must exempt `sha256-*`;
* nothing else should write to these tags.
