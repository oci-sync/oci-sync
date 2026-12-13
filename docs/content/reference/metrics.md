---
title: Metrics
weight: 40
description: What the builder and the API export to Prometheus.
---

Both serve `/metrics` on `OCISYNC_METRICS_LISTEN` (9090), next to Go's and the process'
own. The alerts that use them are in [Monitoring]({{< relref "/guides/monitoring" >}}).

The builder exports:

| Metric | |
|---|---|
| `ocisync_cache_used_bytes`, `ocisync_cache_quota_bytes`, `ocisync_cache_images`, `ocisync_cache_layers`, `ocisync_cache_oldest_seconds` | The cache |
| `ocisync_cache_hits_total`, `ocisync_cache_misses_total`, `ocisync_cache_saved_bytes_total` | What it saved |
| `ocisync_feed_enabled`, `ocisync_feed_age_seconds`, `ocisync_feed_max_age_seconds`, `ocisync_feed_failing` | Each vulnerability database |
| `ocisync_signing_enabled`, `ocisync_signing_key_active`, `ocisync_signing_key_expiry_seconds`, `ocisync_resign_pending` | Signing keys |
| `ocisync_runs_open`, `ocisync_run_oldest_open_seconds`, `ocisync_rules_overdue`, `ocisync_runs_failed_day` | Runs |
| `ocisync_tags`, `ocisync_pushed_tags` | Tags by their newest state, and those in the internal registry |
| `ocisync_risks_pending`, `ocisync_risks_expiring` | Waiting for a decision; ending within 30 days |
| `ocisync_notifications_unsent` | Mail and webhooks that fail |
| `ocisync_malware_enabled`, `ocisync_malware_engine_failing`, `ocisync_malware_db_age_seconds`, `ocisync_malware_db_max_age_seconds` | [Malware scanning]({{< relref "/guides/malware-scanning" >}}) and the ClamAV database. The rest are there only while it is on |
| `ocisync_malware_layers_scanned_total`, `ocisync_malware_layers_infected_total`, `ocisync_malware_layers_failed_total`, `ocisync_malware_cache_hits_total` | Layers scanned, with a detection, whose scan did not finish, and whose result was current |
| `ocisync_malware_detections_total`, `ocisync_malware_skipped_files_total` | Files flagged, and not scanned |
| `ocisync_malware_scan_seconds_total` | Time spent scanning: divided by the layers scanned, the time per layer |
| `ocisync_malware_overrides_pending` | Overrides waiting for a decision |

The API exports `ocisync_http_request_seconds`, by operation and status.
