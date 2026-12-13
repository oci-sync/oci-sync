---
title: Monitoring
weight: 120
description: Health checks, logs, metrics and alerts.
---

`/healthz` and `/readyz` are on the metrics port, `OCISYNC_METRICS_LISTEN` (9090), with
`/metrics`. Never expose it. Logs are JSON on stderr, and hold no secrets.

With the chart, `podMonitor: {enabled: true}` has Prometheus scrape both, and
`prometheusRule: {enabled: true}` adds the alerts of
{{< repo "deploy/helm/oci-sync/files/alerts.yaml" >}}:

| Alert | When |
|---|---|
| `OCISyncBuilderDown`, `OCISyncAPIErrors` | The builder is down; the API answers with errors |
| `OCISyncNoSigningKey`, `OCISyncSigningKeyExpiring`, `OCISyncSigningKeyExpired`, `OCISyncResignStuck` | Signing is on without an active key; a key's certificate expires within 60 days, the active one within a week; signing again after a rotation does not progress |
| `OCISyncDatabaseStale`, `OCISyncDatabaseMissing`, `OCISyncDatabaseFailing` | A [vulnerability database]({{< relref "vulnerability-databases" >}}) is too old, missing, or cannot be fetched |
| `OCISyncMalwareDatabaseStale`, `OCISyncMalwareEngineFailing` | The ClamAV database is too old; clamd does not answer |
| `OCISyncCacheNearQuota` | The [cache]({{< relref "cache" >}}) is at 90% of its quota |
| `OCISyncScheduleLate`, `OCISyncRunStuck`, `OCISyncRunsFailing` | Rules are overdue, a run does not end, runs fail |
| `OCISyncNotificationsUnsent` | Mail or webhooks fail |

Every metric is in the [metrics reference]({{< relref "/reference/metrics" >}}).
