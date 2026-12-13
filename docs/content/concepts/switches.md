---
title: Switches and evaluation mode
linkTitle: Switches
weight: 70
description: Every service outside has a switch, off by default.
---

Every service outside has a switch, off by default, so that the
[minimal setup]({{< relref "/getting-started/try" >}}) needs none of them. At startup
OCI Sync checks its configuration: a switch that is on but misses what it needs, or a
setting of a service whose switch is off, stops it with a message that says which. A
service that is switched off is never contacted.

| Chart | Variable | Off | On needs |
|---|---|---|---|
| `signing.enabled` | `OCISYNC_SIGNING_ENABLED` (builder) | unsigned, evaluation mode: see below | a key service: one of the signing settings of the [builder]({{< relref "/reference/configuration#builder" >}}) |
| `auth.ldap.enabled` | `OCISYNC_LDAP_ENABLED` (API) | the local administrator is the only account; it may own projects and decide its own risk requests, and the audit log marks each such decision `evaluationMode`. Two risk managers return with the directory | `OCISYNC_LDAP_URL`, the bind DN and password, the base DN |
| `notifications.email.enabled` | `OCISYNC_EMAIL_ENABLED` (builder) | no mail | `OCISYNC_SMTP_HOST`, `OCISYNC_SMTP_FROM` |
| `notifications.webhook.enabled` | `OCISYNC_WEBHOOKS_ENABLED` (builder) | project webhooks are not called | nothing |
| `auth.oidc.enabled` | `OCISYNC_OIDC_ENABLED` | | on the roadmap: `true` is refused |
| `dependencyTrack.enabled` | `OCISYNC_DEPENDENCY_TRACK_ENABLED` | | on the roadmap: `true` is refused |

[Malware scanning]({{< relref "/guides/malware-scanning" >}}) is switched by a platform
admin, in Platform settings → Malware scanning. The configuration only says where clamd
is (`malwareScan.clamav`, `OCISYNC_CLAMD_ADDRESS`): without it, scanning cannot be
switched on and clamd is never contacted.

**From an earlier version**, set the switch of every service you use: a key service,
SMTP, webhook or LDAP setting without it now stops OCI Sync at startup. An installation
that already had signing keeps the database's setting until the builder starts with the
switch, which then decides.

## Without signing

Off, no key service is contacted, and none is needed. Scans, the gate, accepted risks and
trust policies apply as before. The SBOM, the VEX and the
[admission attestation]({{< relref "admission-attestation" >}}) are still made and
attached as referrers, unsigned, and the attestation says `"signed": false`. Upstream
signatures are carried over.

What is lost is the proof: anybody who can push to the internal registry can put an
image there that looks the same, and clusters that require our signature refuse what was
pushed unsigned. So every page of the interface shows *Evaluation mode: signing
disabled, admitted images cannot be verified in production*, the image page and the push
history mark these images *Unsigned*, and `GET /api/v1/system/status` reports
`"evaluationMode": true`. Platform → Signing and trust shows the switch, but cannot
change it.

Turning it on later needs no migration: [Enable signing]({{< relref "/guides/signing" >}}),
then a [backfill]({{< relref "/guides/signing-backfill" >}}).
