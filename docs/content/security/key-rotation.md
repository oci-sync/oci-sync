---
title: Key rotation
weight: 20
description: Rotate the signing key, the key that encrypts registry credentials, and the rest.
---

## Signing key

No image is pulled again, and nothing stops working in between:

1. Create the new key in the key service and get its certificate. For Vault or OpenBao,
   rotating the transit key is enough: the reference then ends in `@2`.
2. Add it under Platform → Signing and trust **without** activating it. It is *staged*,
   and a test signature proves that it works.
3. Download the admission policy again (Platform → Signing and trust → Export for the
   cluster) and apply it, so that clusters trust both keys. With the same CA and subject,
   nothing changes there.
4. Activate it. The old key becomes *verify only*, and everything in the internal
   registry is signed again in the background. The old signature is verified first.
   Admission attestations are issued again with the new key.
5. When the old key shows 0 pending (`ocisync_resign_pending`), delete it in OCI Sync,
   and export and apply the policy once more. Then retire it in the key service.

Certificates warn 60 days ahead, in the interface and with `OCISyncSigningKeyExpiring`.
Renewing a certificate for the same key is a rotation as well. After a key was
**compromised**, do the same, but remove it from the admission policy first: what is not
signed again yet cannot be deployed until it is.

## Registry credentials' encryption key

With **HPKE**, the default: run `oci-sync keygen`, replace both Secrets, restart both,
and enter every registry's password and every webhook again: what was encrypted with the
old key cannot be read any more. With **`vault`** or **`awskms`**, rotate in the key
service instead; old ciphertexts stay readable. See [Secrets]({{< relref "/guides/secrets" >}}).

## Everything else

Replace the Secret and restart what uses it. The Vault or OpenBao token for signing is
read again for every signature, and needs no restart. Upstream trust keys are part of
trust policies: edit the policy, test it, save it.
