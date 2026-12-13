---
title: Admission attestation
weight: 30
description: A signed, short-lived statement of why an image was admitted.
---

A signature says that OCI Sync pushed an image. An attestation says why: every image that
passes the [gates]({{< relref "gates" >}}) gets a signed
[in-toto statement](https://github.com/in-toto/attestation) of the decision, attached to
it as a referrer before its tag is moved. Its predicate,
`https://github.com/oci-sync/oci-sync/attestation/admission/v1`, holds the project, the
sync rule and its version, the upstream image and its original digest, the version of
the risk and trust policies, each gate with its result and reason, the digests of the
SBOMs and scan reports, and each accepted risk with its justification, requester,
approvers and expiry. The [format]({{< relref "/reference/attestation" >}}) is defined by
a JSON schema. Fields are only added to this predicate, never removed or changed, and
each added one is optional.

It is signed with the active signing key, in the formats of
`OCISYNC_ATTESTATION_FORMATS`:

* **notation**: the statement is a referrer of type
  `application/vnd.oci-sync.admission.v1+json`, and has a Notation signature that expires
  with it.
* **cosign**: a Sigstore bundle, attached as cosign v3 attaches one, with a DSSE
  signature by the same key. There is no transparency log: the key is yours.

Without [signing]({{< relref "switches" >}}), it is attached unsigned, and says
`"signed": false`.

## SBOMs and VEX

The SBOM is CycloneDX JSON, made by syft, which Dependency-Track and most tools read;
with `OCISYNC_SBOM_FORMATS=cyclonedx,spdx` there is an SPDX JSON one as well. Each is a
referrer of the platform image it describes, of type `application/vnd.cyclonedx+json`
(or `application/spdx+json`), and the attestation names it by the digest of that
referrer:

```sh
oras discover --artifact-type application/vnd.cyclonedx+json $IMAGE@$PLATFORM_DIGEST
```

An image admitted thanks to accepted risks also gets an OpenVEX attestation of those
risks, which the admission attestation names in `vex`: see
[VEX]({{< relref "vex#at-admission" >}}).

## Short-lived

Each attestation is valid until `validUntil`: at most `OCISYNC_ATTESTATION_DAYS` (30),
and never past the last day of an accepted risk it relies on. OCI Sync issues a new one
three days before (a tenth of the lifetime, if shorter), and whenever the decision
changes: an accepted risk expired, was revoked or renewed, or the key was rotated. The
new one names the old one in `supersedes`, and says `"admitted": false` when the image
no longer passes. Nothing is deleted, and an image pushed before keeps its tag: the old
attestation stops verifying when it expires.

## In a cluster

* An accepted risk that expires stops counting at the end of its day, exactly: so does
  the attestation.
* A revoked risk (a risk manager rejects a validated entry) reaches a cluster that checks
  Notation attestations once the previous attestation expires, that is within
  `OCISYNC_ATTESTATION_DAYS`. Kyverno checks the first attestation that verifies, not
  the newest. With cosign, Kyverno picks the newest by its `timestamp`.
* Kyverno refuses to verify an image with more than 50 attestations of one type, and a
  renewal adds one. With 30 days, an image that never changes gets there after about four
  years; with 7, after one. Shorter is faster to revoke, and reaches that limit sooner.

[Verify in production]({{< relref "/guides/kyverno" >}}) makes a cluster require one.
