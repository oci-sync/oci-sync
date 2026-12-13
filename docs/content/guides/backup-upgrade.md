---
title: Backup, upgrade, recovery
linkTitle: Backup and upgrade
weight: 130
description: What to back up, how to upgrade, and how to recover.
---

* **Back up** PostgreSQL, the HPKE private key (in your vault), and the Helm values. The
  builder's volume needs no backup. The internal registry has its own.
* **Upgrade** with `helm upgrade`. Migrations run first, and the old version keeps
  working while they do. Take a backup before: there is no automatic way back. The API is
  updated without interruption; the builder stops, and continues where it was. Read the
  release notes first: a value or a switch may have changed.
* **Restore**: the database, then start. Runs continue; a daily job compares with the
  internal registry, and whatever is missing there is pushed again at its next run.
* **Lost HPKE key**: make a new pair and enter the credentials again. Nothing else is
  lost.
* **Locked out**: set a new break-glass password, as at the
  [first sign-in]({{< relref "/getting-started/helm#5-first-sign-in" >}}).

With Compose, see [Docker Compose]({{< relref "/getting-started/compose#5-start-it" >}}).
