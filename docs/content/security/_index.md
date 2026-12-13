---
title: Security
weight: 50
description: Verify OCI Sync's own images, rotate keys, and report a vulnerability.
---

* [Verify OCI Sync's images]({{< relref "verify-images" >}}), and its chart, before you
  install them, and in the cluster.
* [Rotate keys]({{< relref "key-rotation" >}}): the signing key, the key that encrypts
  registry credentials, and the rest.
* [The security policy]({{< relref "policy" >}}): how to report a vulnerability, and how
  OCI Sync's releases are signed.

How OCI Sync's own images are scanned, which versions are supported, and the VEX file of
what does not affect it are in {{< repo "security/README.md" >}}.
