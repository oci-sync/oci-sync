---
title: Sign what was admitted unsigned
linkTitle: Signing backfill
weight: 60
description: After turning signing on, sign by digest everything that was admitted in evaluation mode.
---

While [signing]({{< relref "signing" >}}) is off, images are pushed unsigned: the SBOM,
the VEX and the admission attestation are attached, and the attestation says
`"signed": false`. Scans, the gate, accepted risks and trust policies apply as before.
Turning signing on later needs no migration, and nothing is pulled or scanned again.

```mermaid
sequenceDiagram
  actor Admin
  participant B as builder
  participant K as key service
  participant R as internal registry
  Note over B: OCISYNC_SIGNING_ENABLED=false<br/>evaluation mode: pushed unsigned
  Admin->>B: signing.enabled: true, a key service, restart
  Admin->>B: Platform → Signing and trust: add a key, activate it
  Admin->>B: Start backfill
  loop every image no key of ours signed
    B->>K: sign the digest
    B->>R: attach the signature
    B->>R: attach its attestation again, signed
  end
  Note over B: the page shows progress, the audit log the outcome
```

## 1. Turn signing on

Set the switch and a key service, and restart the builder: `signing.enabled: true` in the
chart, `SIGNING_ENABLED=true` with Compose. A switch that is on without a key service
stops the builder with a message that says what is missing.

## 2. Add a key

Under **Platform → Signing and trust**, add a key and activate it. From then on, every
image that is pushed is signed.

## 3. Start the backfill

Still under Platform → Signing and trust, **Start backfill**, or:

```sh
curl -X POST -H "Authorization: Bearer $TOKEN" https://oci-sync.corp.example/api/v1/platform/signing/backfill
```

It signs every image in the internal registry that no key of ours signed, by its digest,
and issues its admission attestation again, signed. The page shows its progress, and the
audit log records who started it and how it ended. Until it is done, a cluster that
requires our signature refuses what was pushed unsigned.

A change of key service or certificate later works the same way: activating the new key
signs everything again, and older signatures stay as long as their key is kept. See
[Key rotation]({{< relref "/security/key-rotation" >}}).
