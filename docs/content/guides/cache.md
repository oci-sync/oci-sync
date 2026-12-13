---
title: Builder cache
weight: 100
description: How the builder keeps pulled layers, and how to size it.
---

The builder keeps pulled layers to push them, to rescan, and not to download a layer
twice. It is not a registry, and nothing else can read it. Under **Platform → Builder
cache**:

| Setting | Default | |
|---|---|---|
| Quota | 500 GB | Before a pull, the oldest images make room. Age counts from the pull, not from the last use |
| Retention | 7 days | Older images are deleted every day at 07:00 UTC. A lowered quota takes effect then, or with the next pull |

Images are deleted earlier when they are blocked, and layers when no image uses them. A
blocked image is judged again from its stored inventory, without another pull, until it
passes. **Purge** deletes every image that no run uses at that moment. An image that is
larger than the quota is refused.

The volume must hold the quota, about 10 GB of databases, and up to
`OCISYNC_MAX_UNPACKED_GB` per running scan. The chart's 620 GB fit the defaults for
typical images; lower the quota if the volume is smaller. An alert fires at 90%.

To grow: raise `builder.persistence.size` (the storage class must allow expansion),
upgrade, then raise the quota. To move it, use a new claim: the cache fills itself again.
