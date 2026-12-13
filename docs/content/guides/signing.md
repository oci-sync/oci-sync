---
title: Enable signing
linkTitle: Signing
weight: 50
description: Sign every admitted image with your key, kept in OpenBao, Vault, a cloud KMS or an HSM.
---

Signing is a [switch]({{< relref "/concepts/switches" >}}) of the builder's
configuration, off by default: `signing.enabled` in the chart, `OCISYNC_SIGNING_ENABLED`
otherwise. Off, nothing is signed, and the interface says on every page that admitted
images cannot be verified in production. On, the builder signs each image it pushes, and its
[admission attestation]({{< relref "/concepts/admission-attestation" >}}) and VEX
attestation, which name its SBOMs and reports by digest, with the active key. Keys never leave their key service.

## With OpenBao

[OpenBao](https://openbao.org) or Vault, with the transit engine. The builder's token
needs to sign, and nothing else:

```hcl
path "transit/sign/*" { capabilities = ["update"] }
```

1. Create the key, not exportable: `bao secrets enable transit`, then
   `bao write -f transit/keys/oci-sync type=ecdsa-p256 exportable=false`.
2. Have your CA issue a code signing certificate for its public key: key usage *digital
   signature* (critical), extended key usage *code signing*, and a subject with country,
   state and organization, so that policies can name it. **The CA should issue nothing
   else**: Kyverno can only pin the CA.
3. Give the builder the address and a token that stays fresh, such as the one the
   OpenBao or Vault agent keeps in a file. With the chart:

   ```yaml
   signing:
     enabled: true
     vault: {addr: "https://vault.corp.example:8200", tokenPath: /vault/secrets/token}
   ```

   The token is read again for every signature, and needs no restart.
   {{< repo "deploy/helm/examples/production.yaml" >}} mounts it with the Secrets Store
   CSI driver. With Compose, the `signing` profile runs the OpenBao Agent with an AppRole
   that may only sign: see [Docker Compose]({{< relref "/getting-started/compose" >}}).
4. Under **Platform → Signing and trust**, add the key: reference `transit/oci-sync@1`,
   always with the version, and the certificate chain, leaf first. A test signature
   proves that it works. Activate it.

## Other key services

The builder's role needs to sign, and nothing else:

| Service | Permission | Reference |
|---|---|---|
| Vault, OpenBao | `path "transit/sign/*" { capabilities = ["update"] }` | `transit/oci-sync@1`, always with the version |
| AWS KMS | `kms:Sign` on an asymmetric `SIGN_VERIFY` key | the key's ARN |
| Azure Key Vault | `keys/sign` | the URL of a key version |
| PKCS#11 | a PIN that can sign | `token label/key label` |

AWS KMS and Azure Key Vault use the pod's workload identity: `OCISYNC_SIGN_AWS_KMS` or
`OCISYNC_SIGN_AZURE`. For testing, the key can be a file: `signing.keyFile.secret`
(`OCISYNC_SIGN_KEY_DIR`), a Secret of PEM private keys, added as source *Key file* with
the file's name as reference. The key is then in the cluster, readable by whoever can
read that Secret: never in production. Notation plugins are on the roadmap.

## HSM (PKCS#11)

The HSM's library needs cgo, so a sidecar loads it. The builder talks to it over a
socket only their own user can open. Add to the values:

{{< include file="deploy/helm/examples/pkcs11.yaml" >}}

Without the chart, the sidecar reads `OCISYNC_P11_SOCKET`, `OCISYNC_P11_MODULE` and
`OCISYNC_P11_PIN_FILE`.

## Turning it on later

From evaluation mode, turning signing on is a configuration change and a restart of the
builder, without a migration. Then a [backfill]({{< relref "signing-backfill" >}}) signs
what was admitted unsigned meanwhile.

**Turning it off** works the same way, and keeps the signatures that exist. Nothing is
signed again while it is off, not even after a rotation, and attestations are issued
unsigned.

To change keys later, see [Key rotation]({{< relref "/security/key-rotation" >}}). To
make clusters require the signature, see
[Verify in production]({{< relref "kyverno" >}}).
