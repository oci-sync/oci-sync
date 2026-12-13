---
title: Gates
weight: 20
description: What an image must pass before it reaches your registry.
---

Every image a sync rule selects goes through the same gates. It reaches the internal
registry only if it passes them all, and then with a signed
[admission attestation]({{< relref "admission-attestation" >}}) that lists each gate,
its result and its reason.

| Gate | Passes when | Otherwise |
|---|---|---|
| Scan | Every selected platform was analysed completely, with vulnerability databases that are fresh enough | *incomplete*: never pushed |
| Risk | Every Critical and High finding has a validated, unexpired [acceptance]({{< relref "/guides/accept-risk" >}}). Findings nobody rates count as High, unless the risk policy says otherwise | *blocked* |
| Trust | The upstream image meets its trust policy, where one is required: a vendor's cosign or Notation signature | *blocked* |
| Malware | With [malware scanning]({{< relref "/guides/malware-scanning" >}}) on, nothing was detected, or each detection has an override; and, unless the project fails open, everything was scanned | *blocked*, or *incomplete* |
| Signing | Unless [signing is off]({{< relref "switches" >}}), the active key signs the image and its attestations | *failed* |

## Admission flow

```mermaid
flowchart TD
  d["Schedule: the rule is due"] --> r["Resolve tags, apply filters, pin digests"]
  r --> k{"Inventory already stored<br/>for this digest?"}
  k -- yes --> s2["Rescan the stored inventory"]
  k -- no --> p["Pull, cached layers first"]
  p --> s["SBOM and scan, every selected platform"]
  s --> m["Merge findings"]
  s2 --> m
  m --> c{"Scan complete and<br/>databases fresh?"}
  c -- no --> b["Not pushed: the reason is recorded"]
  c -- yes --> g{"Every Critical and High<br/>accepted?"}
  g -- no --> b
  b --> i["New risks inbox"]
  g -- yes --> v{"Trust policy and<br/>malware scan pass?"}
  v -- no --> b
  v -- yes --> t["Judge again, in a transaction"]
  t --> u["Push by digest, then SBOM, VEX, attestation, signatures<br/>tag last"]
  u --> h["Push history"]
```

Two rules make the gate hold:

* **It is judged again just before the push**, in a database transaction, so an
  acceptance that expires or is revoked during a run counts.
* **The tag moves last.** Blobs, the manifest by digest and every referrer are pushed
  first; a tag never points at an image without its SBOM, attestation and, unless signing
  is off, its signature.

A blocked image is not pulled again: it is judged again from its stored inventory at
each run, until it passes. A new database rescans what is current, the same way.

Findings are never merged across CVEs: an advisory that covers several CVEs counts as
several findings, so one acceptance cannot let others through.
