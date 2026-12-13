# Security

## Reporting a vulnerability

Report it privately: in this repository's **Security** tab, choose **Report a
vulnerability**. Don't open a public issue. Scans, supported versions and the VEX
file are described in [security/](security/README.md).

## Verifying a release

Every image and chart that OCI Sync releases is signed with **cosign keyless** by
the release workflow of `github.com/oci-sync/oci-sync`, on its `vX.Y.Z` tag.

<!-- verify-release: run by .github/workflows/release.yml, the same in SECURITY.md and docs/content/security/verify-images.md -->
```sh
cosign verify ghcr.io/oci-sync/oci-sync:X.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/oci-sync/oci-sync/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$'
cosign verify ghcr.io/oci-sync/charts/oci-sync:X.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/oci-sync/oci-sync/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$'
```

The first command verifies the image, the second the chart. The release workflow
runs both on every release, before the GitHub Release is created.

### In Kubernetes, with Kyverno

[deploy/verify/kyverno/verify-oci-sync-keyless.yaml](deploy/verify/kyverno/verify-oci-sync-keyless.yaml)
is an ImageValidatingPolicy (Kyverno 1.17 or later) that checks the same signature
on every pod running a `ghcr.io/oci-sync/*` image. It starts in Audit mode; its
header says how to refuse pods instead.

### Attestations

The image also carries three attestations, signed keylessly by the release
workflow: SLSA build provenance, a CycloneDX SBOM and the Trivy vulnerability
report. The GitHub Release has the same SBOM, the scan report and the VEX file.

```sh
gh attestation verify oci://ghcr.io/oci-sync/oci-sync:X.Y.Z --repo oci-sync/oci-sync
gh attestation verify oci://ghcr.io/oci-sync/oci-sync:X.Y.Z --repo oci-sync/oci-sync \
  --predicate-type https://cyclonedx.org/bom
```

### Development images

`:main` and `:sha-<commit>` are signed by the `Image scan` workflow on `main`, not
by the release workflow, so they fail the checks above: only releases pass.

## How the signing works

There is no signing key to store, rotate or lose. For each signature, the workflow
proves its identity to Sigstore's certificate authority (Fulcio) with its GitHub
OIDC token, and gets a certificate for that identity, valid for ten minutes. The
signature is recorded in Sigstore's public transparency log (Rekor), which proves
it was made while the certificate was valid, so it stays valid afterwards. Sigstore
renews its own roots, and cosign fetches them through TUF.

What you trust is therefore GitHub's OIDC issuer, Sigstore, and the identity in
the commands above: the release workflow file, on a release tag of this repository.
Anyone who can push a `vX.Y.Z` tag to the repository can produce such a signature,
so tag pushes are limited to the maintainers.
