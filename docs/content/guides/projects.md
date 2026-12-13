---
title: Create a project
weight: 10
description: Add a source registry, create a project, give it members and a risk manager.
---

A project is a team's corner of the internal registry: what it syncs lands under
`registry.internal/<project>/`. It has its own members, sync rules, risk whitelist and
settings, and at least one risk manager.

## 1. Add a source registry

A platform admin adds each registry images come from, once, under **Platform → Source
registries**: its URL, how to sign in (anonymously, with an account, or with the
builder's cloud identity), and whether it is reached through the proxy or *direct*.
Every registry is **tested before it is saved**, with a sample repository: the test
says which step failed and which host it tried. The hosts it contacts are added to the
[firewall allowlist]({{< relref "firewall" >}}).

Registry passwords are encrypted before they are stored, and only the builder can
decrypt them: see [Secrets]({{< relref "secrets" >}}).

{{< repo "examples/registries/" "examples/registries" >}} has request bodies for Docker
Hub, Quay, registry.k8s.io, ECR, Artifact Registry and a classic Helm repository. With a
token, test one and then save what passed:

```sh
api() { curl -sS --fail-with-body -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' "$@"; }
B=https://oci-sync.corp.example/api/v1
jq -n --slurpfile c registries/quay.json '{connection: $c[0], sampleRepository: "prometheus/busybox"}' |
  api -d @- $B/platform/registry-tests
```

## 2. Create the project

Under **Platform → Projects**, a platform admin creates the project with its first
owner. The project's name is the first part of every repository it pushes: it must be
a namespace the internal registry accepts, created there beforehand where the registry
needs it (a Harbor project, a GitLab group, ECR repositories).

## 3. Members and risk managers

The platform admin assigns the project's **risk managers**: people, never groups, who
accept or reject risks. The requester of a risk can never validate it, so give the
project two risk managers, or two for known exploited vulnerabilities, which need
**two** validations. See [Roles]({{< relref "/concepts/roles" >}}).

Owners then add **members**, users or directory groups, as owners, developers or read
only, in the project's settings.

## 4. Allow registries

In the project's settings, an owner allows the source registries the project may pull
from. A sync rule can only name an allowed registry.

## 5. Policies

The project starts with the platform's risk policy. An owner can make it stricter, never
looser: shorter acceptances, more approvers, nothing that cannot be scanned.
{{< repo "examples/risk/" "examples/risk" >}} has a strict platform policy and a
stricter project. In the settings, the owner also chooses whether to push what could not
be scanned for malware completely, and the project's webhooks.

Next: [sync rules]({{< relref "sync-rules" >}}).
