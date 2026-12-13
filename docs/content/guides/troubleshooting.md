---
title: Troubleshooting
weight: 140
description: What you see, and why.
---

| What you see | Why |
|---|---|
| Every image is *incomplete* | A database is missing or too old: Platform → Vulnerability databases. Right after the installation, the first download takes a while |
| *blocked*: "malware found" | The image page's Malware card says which file, layer and signature. A false positive needs an [override]({{< relref "malware-scanning#overrides" >}}) |
| *incomplete*: "malware scan … not scanned completely" | A file over a [limit]({{< relref "malware-scanning#limits" >}}), or clamd failed or timed out. Raise the limit (and clamd's `StreamMaxLength` with it), or let the project fail open |
| The builder does not start: "clamd at … does not answer" | `OCISYNC_CLAMD_ADDRESS`, the network policy, or clamd without a database yet: its first start downloads one. Or switch scanning off in Platform settings |
| Malware scanning cannot be switched on | "The builder has no clamd": set `OCISYNC_CLAMD_ADDRESS` and restart the builder. "did not answer the builder's last check": as above; the builder checks every 15 minutes |
| *incomplete*: Maven | The mirror answered 429 or 5xx. The run tries again by itself |
| *failed*: no signing key is active | Add one and activate it, or [switch signing off]({{< relref "/concepts/switches" >}}) |
| OCI Sync does not start: "…is not true" | A setting of a service whose [switch]({{< relref "/concepts/switches" >}}) is off. Switch it on, or remove the setting |
| *failed*: Docker manifests | The internal registry must keep them: see [Any registry]({{< relref "/concepts/registry-agnostic" >}}) |
| *failed*: "does not list … among the referrers" | Without the Referrers API, something else rewrote the `sha256-<digest>` tag, or tag immutability refused it. The run tries again |
| A registry test times out | The proxy or firewall: the steps of the test say which host. Without a proxy, the registry must be *direct*, and the builder's egress open |
| "private addresses" | Direct registries inside need *allow private addresses* |
| A rule selects nothing | Tags with a suffix (`1.29.1-alpine`) are pre-releases to a version range. Use a pattern |
| The builder does not start: data directory | Another builder uses the volume, or it is not writable for user 65532 |
| Scans fail: Landlock | The node's kernel or seccomp profile. See the [requirements]({{< relref "/getting-started" >}}) |
| A user "does not exist" | They must match the LDAP filter exactly once |
| A group "does not exist" | It must match `OCISYNC_LDAP_GROUP_FILTER` exactly once, under `OCISYNC_LDAP_GROUP_BASE_DN` |
| A group's members have no access | `OCISYNC_LDAP_MEMBER_FILTER` must find the group by the member's DN. They get it at their next sign-in, or within the hour |
| Nobody can sign in after setting up groups | The service account must be allowed to search the groups: a failed group search refuses the sign-in |
