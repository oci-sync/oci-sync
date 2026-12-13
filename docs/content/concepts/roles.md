---
title: Roles and separation of duties
linkTitle: Roles
weight: 50
description: Who may do what, and why nobody accepts their own risk.
---

| Role | Given by | May |
|---|---|---|
| Platform admin | platform admin, to users or groups | Registries, keys, trust, databases, cache, projects, the audit log. Has an owner's rights in every project, but decides on risks only as its risk manager |
| Auditor | platform admin, to users or groups | Read every project, decide nothing |
| Risk manager | platform admin, per project | Accept or reject risks. Never their own, except [without a directory]({{< relref "switches" >}}) |
| Owner | platform admin, then owners, to users or groups | Project settings, members, allowed registries |
| Developer | owner, to users or groups | Rules, runs, risk requests |
| Read only | owner, to users or groups | Read |

## Separation of duties

* A High or Critical finding blocks until a risk manager validates a request for that
  CVE, in that package version, in that repository. **The requester can never
  validate**, whatever roles they hold. A known exploited CVE needs **two** risk
  managers, who must be different people: give such projects two.
* High residual risk can be accepted for at most 8 months, and Critical never. A project
  can only make the platform's limits stricter.
* Risk managers are always people, never groups: a decision is personal.
* Every decision, and every change to keys, policies and settings, is in the audit log,
  in the same transaction as the change itself.

## Accounts

* Accounts come from the directory, and are checked again every hour. Who disappears from
  it loses access; if the directory is down, access lasts 24 hours.
* A role can be given to a directory group, once groups are set up
  (`OCISYNC_LDAP_GROUP_BASE_DN`): every member has it. Someone with several roles in a
  project has the highest. Who is in a group is read at sign-in and at the hourly check.
* The local break-glass account is for emergencies, when the directory fails; every
  sign-in with it is audited. Without a directory, in evaluation mode, it is the only
  account: it may own projects and decide its own risk requests, and the audit log marks
  each such decision `evaluationMode`.
* API tokens (your name → API tokens) can do what their owner can, except create tokens.
  They last at most 365 days.
