---
title: Attestation format
weight: 30
description: The admission predicate, its JSON schema, and the media types of what OCI Sync attaches.
---

The admission attestation is an [in-toto statement](https://github.com/in-toto/attestation)
v1 whose predicate type is `https://github.com/oci-sync/oci-sync/attestation/admission/v1`.
Its JSON schema is published as it is in the repository:
{{< site-link path="attestation/admission-v1.schema.json" text="admission-v1.schema.json" >}}
({{< repo "docs/attestation/admission-v1.schema.json" "source" >}}). Fields are only
added to this predicate, never removed or changed, and each added one is optional. Why it
exists, and how long it lasts: [Admission attestation]({{< relref "/concepts/admission-attestation" >}}).

## Predicate fields

{{< attestation-fields >}}

## What is attached to an image

| What | Referrer artifact type | Proof |
|---|---|---|
| Admission attestation, Notation | `application/vnd.oci-sync.admission.v1+json` | a Notation signature, expiring with it |
| Admission and VEX attestations, cosign | `application/vnd.dev.sigstore.bundle.v0.3+json` | a DSSE signature, by the same key |
| OpenVEX attestation of the accepted risks, Notation | `application/vnd.in-toto+json`, predicate type `https://openvex.dev/ns` | a Notation signature |
| CycloneDX SBOM, each platform | `application/vnd.cyclonedx+json` | named by digest in the admission attestation |
| SPDX SBOM, each platform, with `OCISYNC_SBOM_FORMATS=cyclonedx,spdx` | `application/spdx+json` | the same |
| Malware report, each platform | `application/vnd.ocisync.malware-report.v1+json` | the same |

The image itself has a Notation signature by the active key.

Without [signing]({{< relref "/concepts/switches#without-signing" >}}), each is attached
unsigned, and the attestation says `"signed": false`.
