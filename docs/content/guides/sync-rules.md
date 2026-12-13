---
title: Sync rules
weight: 20
description: Choose which images and charts a project brings in, and when.
---

A sync rule names one source registry and a repository, or a pattern of repositories, and
selects tags: by pattern, by version range, the newest few, or one pinned digest. It runs
on a schedule. Each run resolves the tags, pins their digests, and sends each image
through the [gates]({{< relref "/concepts/gates" >}}); what passes is pushed to
`registry.internal/<project>/<registry alias>/<repository>`, with the same digest.

## Create one

In the project, **Sync rules → New rule**: the registry, the repository (or, under
*Advanced*, a regular expression), then the tags. The editor fetches the tags when you
reach that step and shows, live, what the rule selects and what it leaves out. Then the
schedule, as cron in UTC, and optionally a pull window and rate limits.

Owners may restrict editing rules to owners, in the project's settings.

## Select tags

| Filter | What it does |
|---|---|
| Include, Exclude | Regular expressions (RE2) on the tag |
| Semantic version range | Such as `>=1.29, <1.31`. A tag with a suffix, such as `1.29.1-alpine`, is a pre-release to it: use a pattern instead |
| Latest N | The newest N of what is left |
| Max age | Not older than so many days |
| Architectures | Only these platforms are scanned and pushed |
| Pinned digests | One digest, whatever upstream does with the tag |

{{< repo "examples/rules/" "examples/rules" >}} has a rule for each:

{{< include file="examples/rules/latest-patches.json" >}}

With a token, and the `api` function of [Create a project]({{< relref "projects#1-add-a-source-registry" >}}), set the registry first:

```sh
jq --arg r "$REGISTRY_ID" '.registryId = $r' rules/family.json | api -d @- $B/projects/$PROJECT_ID/rules
```

## What happens at each run

A missed run is caught up once. Each image is pulled once, scanned, and judged; one that
is blocked is judged again from its stored inventory at the next run, without another
pull, until it passes. The project's **Push history** lists what was pushed, and
**Images** what was found in each, and why it was or was not pushed.

A rule that selects nothing: see [Troubleshooting]({{< relref "troubleshooting" >}}).
