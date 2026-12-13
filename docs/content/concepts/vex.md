---
title: Risk acceptances as VEX
linkTitle: VEX
weight: 40
description: Each whitelist entry is a VEX statement, exported and attached to the image it admits.
---

Each whitelist entry is a [VEX](https://openvex.dev) statement. Whoever requests one
says what is true of the image:

| Status | Means | Also needs |
|---|---|---|
| Affected, risk accepted | The image is exposed; the risk is accepted, mitigated or waits for a fix | A treatment: likelihood, impact, mitigations, expiry |
| Not affected | It cannot be exploited here | One of the five OpenVEX justifications: `component_not_present`, `vulnerable_code_not_present`, `vulnerable_code_not_in_execute_path`, `vulnerable_code_cannot_be_controlled_by_adversary`, `inline_mitigations_already_exist` |
| Fixed | The installed version has the fix, although the scanner says otherwise | |

Each needs the same validation, by a risk manager who is not the requester, and lets the
finding through once validated. An entry records the vulnerability, the image as a
`pkg:oci` purl, the packages as purls from the SBOM, the status, the justification code
and text, the requester, the approvers, and when it was created and expires. How to
request and decide one: [Accept a risk]({{< relref "/guides/accept-risk" >}}).

## Export

Risk whitelist → Export register → OpenVEX or CycloneDX VEX, or:

```sh
curl -H "Authorization: Bearer $TOKEN" \
  "https://oci-sync.corp.example/api/v1/projects/$PROJECT_ID/vex?format=cyclonedx"   # or openvex
```

It holds what is in force now: validated entries that have not expired, and open
requests as `under_investigation` (`in_triage` in CycloneDX). Rejected, withdrawn,
replaced and expired entries are left out; the register (CSV or PDF) has those. An image
is named by repository, without a digest, since an entry covers that package version in
every tag. Neither format has a field for approvers or expiry: they are in the notes,
and in CycloneDX also in the `oci-sync:expires` property. Dependency-Track imports
CycloneDX VEX into a project; how it matches these packages to its components is not
tested yet.

## At admission

An image admitted thanks to accepted risks gets, next to its
[admission attestation]({{< relref "admission-attestation" >}}), an OpenVEX in-toto
attestation (predicate type `https://openvex.dev/ns`) of those risks: signed with the
same key in the same formats, valid as long, and re-issued with it. The admission
attestation names its digest in `vex`. Trivy reads it:

```sh
trivy image --vex oci $IMAGE@$DIGEST
```

Trivy hides the findings that are not affected or fixed, and still reports the accepted
ones. It checks no signature, and reads the first VEX attestation the registry lists,
which after a renewal may be an older one: for a decision, verify the admission
attestation. Verify the VEX attestation by hand as the admission one, with its own type:

```sh
oras discover --artifact-type application/vnd.in-toto+json $IMAGE@$DIGEST
notation verify $IMAGE@sha256:<VEX attestation digest>
cosign verify-attestation --key oci-sync.pub --insecure-ignore-tlog=true \
  --type https://openvex.dev/ns $IMAGE@$DIGEST
```

With cosign, both attestations are Sigstore bundles: count both toward Kyverno's limit of
50 per image.
