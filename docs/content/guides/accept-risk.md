---
title: Accept a risk
weight: 30
description: Let a Critical or High finding through, as a VEX statement validated by a risk manager.
---

A Critical or High finding blocks its image until a risk manager validates a request for
that vulnerability, in that package version, in that repository. Each request is a
[VEX statement]({{< relref "/concepts/vex" >}}): whoever asks says what is true of the
image, and a risk manager who is not them decides.

## 1. Request it

A developer or owner opens the project's **Risk whitelist → New risks**, or an image's
findings, and chooses **Assess** on a finding, or on several at once. They choose:

| Status | Means | Also needs |
|---|---|---|
| Affected, risk accepted | The image is exposed; the risk is accepted, mitigated or waits for a fix | Likelihood, impact, mitigations and an expiry |
| Not affected | It cannot be exploited here | One of the five OpenVEX justifications |
| Fixed | The installed version has the fix, although the scanner says otherwise | |

and a justification. The expiry is bounded by the policy: High residual risk for at most
8 months by default, and Critical never.

## 2. Decide

Risk managers get a notification, and find the request under **Waiting for your
decision**. They **Validate** or **Reject** it, alone or several at once. A known
exploited vulnerability needs **two** risk managers. Once validated, the finding stops
blocking at the next run, and the image's admission attestation lists the accepted risk,
with its justification, requester, approvers and expiry.

Without a directory, in [evaluation mode]({{< relref "/concepts/switches" >}}), the
administrator is the only account and decides alone; the audit log marks each such
decision.

## 3. Later

* **It expires** at the end of its last day, exactly. The image's attestation is valid no
  longer than that, and the image blocks again unless the risk is renewed.
* **Revoke it**: a risk manager rejects a validated entry. The next attestation says
  `"admitted": false`; see [what that means in a cluster]({{< relref "/concepts/admission-attestation#in-a-cluster" >}}).
* **Export the register**: Risk whitelist → Export register, as OpenVEX, CycloneDX VEX,
  CSV or PDF; see [VEX]({{< relref "/concepts/vex#export" >}}).

A malware detection that is a false positive is not a risk: it needs an
[override]({{< relref "malware-scanning#overrides" >}}).
