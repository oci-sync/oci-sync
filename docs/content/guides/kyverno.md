---
title: Verify in production with Kyverno
linkTitle: Verify with Kyverno
weight: 80
description: Make clusters run only images that OCI Sync admitted, signed with your key.
---

OCI Sync signs, unless [that is off]({{< relref "signing" >}}); the cluster has to check.
Two checks work together:

1. **Only the internal registry.** A policy about signatures says nothing about images
   from elsewhere. Apply
   {{< repo "examples/cluster/only-internal-registry.yaml" >}}, built into Kubernetes,
   with `registry.internal` changed to your registry.
2. **Only admitted images**, from that registry: each must carry a valid
   [admission attestation]({{< relref "/concepts/admission-attestation" >}}) that admits
   it, signed by your CA.

## Require the admission attestation

{{< repo "deploy/verify/kyverno/verify-admitted-images.yaml" >}} makes a cluster require
one for every image from `registry.internal/*`. Its header says what to change: put your
CA in it, the root of the chain of OCI Sync's signing key (Platform → Signing and trust →
Export for the cluster), and your registry. It needs Kyverno 1.17 or later.

{{< include file="deploy/verify/kyverno/verify-admitted-images.yaml" >}}

Attestations are short-lived: a revoked risk reaches the cluster when the attestation
before it expires, within `OCISYNC_ATTESTATION_DAYS`. Kyverno refuses an image with more
than 50 attestations of one type, and each renewal adds one: see
[In a cluster]({{< relref "/concepts/admission-attestation#in-a-cluster" >}}).

## Require the signature only

Platform → Signing and trust → Export for the cluster also has a policy that requires
only our signature, for [Kyverno](https://kyverno.io), Ratify, or the `notation`
command. {{< repo "examples/cluster/" "examples/cluster" >}} has the ones made from the
example chain: **export your own**.

{{< include file="examples/cluster/kyverno.yaml" >}}

## By hand, with Notation

The export for the `notation` command has the CA, and a trust policy at the `strict`
level, which checks expiry. For the example chain:

{{< include file="deploy/verify/notation/trustpolicy.json" >}}

Save it as `trustpolicy.json`, and the CA in `truststore/x509/ca/oci-sync/`, in
Notation's configuration directory. Then:

```sh
IMAGE=registry.internal/team/up/library/nginx
DIGEST=$(oras resolve $IMAGE:1.29)
notation verify $IMAGE@$DIGEST
# its attestations; the one in use is the newest
oras discover --artifact-type application/vnd.oci-sync.admission.v1+json $IMAGE@$DIGEST
notation verify $IMAGE@sha256:<attestation digest>
```

With cosign attestations (`OCISYNC_ATTESTATION_FORMATS` lists `cosign`), use the public
key of the signing certificate, the first of the chain, and no transparency log:

```sh
openssl x509 -in signing-cert.pem -noout -pubkey > oci-sync.pub
cosign verify-attestation --key oci-sync.pub --insecure-ignore-tlog=true \
  --type https://github.com/oci-sync/oci-sync/attestation/admission/v1 $IMAGE@$DIGEST
```

To verify OCI Sync's own images, not those it admits, see
[Verify OCI Sync's images]({{< relref "/security/verify-images" >}}).
