---
title: Verify OCI Sync's images
weight: 10
description: Check that an image or chart of OCI Sync was built by its release workflow, before installing it and in the cluster.
---

Every image and chart that OCI Sync releases is signed with **cosign keyless** by the
release workflow of `github.com/oci-sync/oci-sync`, on its `vX.Y.Z` tag. There is no key
to trust: the identity in these commands is the release workflow file, on a release tag.

## Before installing

The image, then the chart:

<!-- verify-release: run by .github/workflows/release.yml, the same in SECURITY.md and docs/content/security/verify-images.md -->

```sh
cosign verify ghcr.io/oci-sync/oci-sync:X.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/oci-sync/oci-sync/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$'
cosign verify ghcr.io/oci-sync/charts/oci-sync:X.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/oci-sync/oci-sync/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$'
```

The release workflow runs both commands on every release, before the GitHub Release is
created, and fails if this page gives other ones.

The image also carries three attestations, signed keylessly by the same workflow: SLSA
build provenance, a CycloneDX SBOM and the Trivy vulnerability report. The GitHub Release
has the same SBOM, the scan report and the VEX file.

```sh
gh attestation verify oci://ghcr.io/oci-sync/oci-sync:X.Y.Z --repo oci-sync/oci-sync
gh attestation verify oci://ghcr.io/oci-sync/oci-sync:X.Y.Z --repo oci-sync/oci-sync \
  --predicate-type https://cyclonedx.org/bom
```

`:main` and `:sha-<commit>` are signed by the `Image scan` workflow on `main`, not by the
release workflow, so they fail these checks: only releases pass.

## In the cluster

{{< repo "deploy/verify/kyverno/verify-oci-sync-keyless.yaml" >}} is an
ImageValidatingPolicy (Kyverno 1.17 or later) that checks the same signature on every pod
running a `ghcr.io/oci-sync/*` image. It starts in Audit mode; its header says how to
refuse pods instead.

{{< include file="deploy/verify/kyverno/verify-oci-sync-keyless.yaml" >}}

To require that the images OCI Sync admits carry its attestation, see
[Verify in production with Kyverno]({{< relref "/guides/kyverno" >}}).
