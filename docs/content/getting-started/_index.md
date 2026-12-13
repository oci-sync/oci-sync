---
title: Getting started
weight: 10
description: Try OCI Sync in five minutes, then install it with Compose or Helm.
---

The [5-minute trial]({{< relref "try" >}}) needs Docker and nothing else. For an
installation, pick a target: [Kubernetes with the chart]({{< relref "helm" >}}), the
recommended one, or [one Docker host with Compose]({{< relref "compose" >}}). Both run
the same image; only the configuration differs.

## Requirements

| What | Details |
|---|---|
| Kubernetes | 1.30 or newer, with a network plugin that enforces NetworkPolicy. Linux 6.7 or newer on the builder's node confines the scanners' network as well; from 5.13, only their files. The container runtime's default seccomp profile must allow Landlock (containerd and CRI-O do). |
| PostgreSQL | 17; older ones are not tested. Two roles: an owner that migrates, and a service role without rights to alter tables or the audit log. |
| Internal registry | Any registry that implements the OCI Distribution spec and keeps Docker-format manifests: see [Any registry]({{< relref "/concepts/registry-agnostic" >}}). One account that can push, or the builder's own AWS or Google identity. Create one repository namespace per OCI Sync project and `oci-sync-db` where the registry needs them (a Harbor project, a GitLab group, ECR repositories). |
| Key service | Vault or OpenBao transit, AWS KMS, Azure Key Vault, or a PKCS#11 HSM. Keys never leave it. Not needed [without signing]({{< relref "/concepts/switches" >}}). A key file is for testing only. |
| Builder | One pod. 8 GB of memory requested, 24 GB allowed, and a volume of 620 GB with the default settings. |
