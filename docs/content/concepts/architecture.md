---
title: Architecture
weight: 10
description: One binary in several roles, and who talks to whom.
---

OCI Sync is one binary that runs in several roles:

* **api**: the web interface and the REST API, two replicas or more. It has no way out
  to upstream registries, and cannot decrypt registry credentials. The interface uses
  nothing but the [public API]({{< relref "/reference/api" >}}).
* **builder**: one pod that pulls, scans, judges, signs and pushes. It is the only part
  that talks to the outside, and only over HTTPS, through the corporate proxy unless a
  registry is marked *direct*. Its scanners run as libraries in a child process of the
  same binary, with no credentials, a memory limit, a timeout and, on Linux, Landlock.
* **migrate**: applies database migrations before every install and upgrade.

PostgreSQL holds the state and the job queue: there is no other store, and the builder's
volume is only a cache. Scheduling is inside the builder too, so there is no CronJob.

```mermaid
flowchart LR
  user["Browser / API client"]
  ldap["LDAP"]

  subgraph cz["Connected zone (Kubernetes)"]
    api["api pods<br/>REST + web interface<br/>no upstream egress"]
    pg[("PostgreSQL<br/>state + job queue")]
    subgraph bp["builder pod"]
      builder["builder<br/>schedule, pull, gate,<br/>sign, push"]
      child["scan child process<br/>syft, trivy, osv-scanner<br/>no credentials"]
      cache[("bounded cache")]
    end
    kms["Key service<br/>OpenBao, Vault, KMS, HSM"]
  end

  proxy["Corporate HTTPS proxy"]
  up["Upstream registries<br/>and Helm repositories"]
  feeds["Vulnerability databases"]

  subgraph iz["Internal zone"]
    reg["Your registry<br/>any OCI registry"]
    adm["Cluster admission<br/>Kyverno, Ratify"]
  end

  user --> api
  api --> ldap
  api --> pg
  builder --> pg
  builder -- "decrypt, sign" --> kms
  builder --> cache
  builder --> child
  child --> cache
  builder --> proxy
  proxy --> up
  proxy --> feeds
  builder -- "images, referrers, databases" --> reg
  adm --> reg
```

The API and the builder never talk to each other: the API writes what people ask for to
PostgreSQL, and the builder picks it up as a job. Each has a NetworkPolicy that lets it
reach what it needs and nothing else: see the [firewall allowlist]({{< relref "/guides/firewall" >}}).

What the builder does with each image is in [Gates]({{< relref "gates" >}}).
