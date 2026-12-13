# OCI Sync: design

Status: **confirmed 2026-11-29**, including the proposed resolutions C1-C9.
Items marked **[unverified]** come from library knowledge and have not been
tested in this environment. Each names the phase that tests it.

## 1. Architecture

```mermaid
flowchart LR
  user["Browser / API client"]
  ldap["LDAP"]

  subgraph cz["Connected zone (Kubernetes)"]
    api["api pods (x2)<br/>REST + embedded UI<br/>no upstream egress"]
    pg[("PostgreSQL<br/>state + River queue")]
    subgraph bp["builder pod (StatefulSet x1)"]
      builder["builder<br/>dispatcher, pull, gate,<br/>sign, push"]
      child["scan child process<br/>syft, trivy, osv-scanner<br/>no credentials"]
      maven["loopback Maven proxy<br/>records 429 / 5xx"]
      cache[("bounded cache<br/>PVC, OCI layout")]
    end
    kms["Vault / KMS / HSM"]
  end

  proxy["Corporate HTTPS proxy<br/>or Artifactory / Nexus"]
  up["Upstream registries<br/>and Helm repos"]
  feeds["trivy DBs, OSV, NVD,<br/>KEV, EPSS"]
  mvn["Maven mirror / Central"]

  subgraph iz["Internal zone"]
    reg["registry.internal<br/>any OCI registry"]
    adm["Cluster admission<br/>Kyverno / Ratify"]
  end

  user --> api
  api --> ldap
  api --> pg
  api -- "encrypt only" --> kms
  builder --> pg
  builder -- "decrypt, sign" --> kms
  builder --> cache
  builder --> child
  child --> cache
  child --> maven
  builder --> proxy
  maven --> proxy
  proxy --> up
  proxy --> feeds
  proxy --> mvn
  builder -- "images, referrers, DB mirror" --> reg
  reg -- "responses only: mirrored DBs" --> builder
  adm --> reg
```

### Per-rule run

```mermaid
flowchart TD
  d["Dispatcher (River periodic, leader-elected)<br/>claims rules where next_run_at is due"] --> r["Resolve tags, apply filters, pin digests"]
  r --> k{"Complete SBOM already<br/>stored for this digest?"}
  k -- yes --> s2["Rescan stored SBOM"]
  k -- no --> p["Pull, cached layers first<br/>rate limit + parallel slots"]
  p --> s["SBOM + scan, every selected platform"]
  s --> m["Merge findings"]
  s2 --> m
  m --> c{"Scan complete and<br/>DBs fresh enough?"}
  c -- no --> b["Do not push<br/>delete from cache, record reason"]
  c -- yes --> g{"Every Critical/High has a<br/>validated, unexpired entry?"}
  g -- no --> b
  b --> i["New risks inbox"]
  g -- yes --> l["Ensure layers are in the cache"]
  l --> v{"Upstream trust policy OK?"}
  v -- "required and failed" --> b
  v -- ok --> t["Re-check gate in a transaction"]
  t --> u["Push by digest, then SBOM, report, signature<br/>tag last"]
  u --> h["Push history"]
```

## 2. Key decisions

| # | Decision | Why |
|---|---|---|
| D1 | One binary, several roles: `api`, `builder`, `migrate`, `scan-child` | API pods need no upstream egress and cannot decrypt registry secrets. NetworkPolicy enforces it. |
| D2 | Connection tests and tag listing run as River jobs on the builder; the UI polls | Follows from D1. |
| D3 | Scanners run **as libraries**, in a re-exec'd child of the same binary with no credentials, a memory limit and a timeout | They parse hostile input. A panic or OOM must not kill the builder or expose keys. It also isolates library global state. |
| D4 | One builder replica with an RWO volume; concurrency is inside the process | Gives exact cache accounting and oldest-first eviction. A crash resumes from River. |
| D5 | Trivy analyses the image itself once; its package list is stored **next to** the syft SBOM and used for rescans | Trivy documents that SBOMs from other tools may give inaccurate results. Rescans still need no pull. |
| D6 | A blocked digest is not pulled again until its stored-SBOM rescan passes the gate | The cache drops blocked images at once, so each cron run would otherwise re-download them. |
| D7 | The gate is re-evaluated in a DB transaction just before the push | Closes the gap if an entry expires or is revoked mid-run. |
| D8 | Push order: blobs, manifests by digest, referrers, **tag last** | A tag never points at an image without its SBOM and, unless signing is off, its signature. |
| D9 | Distinct CVEs are never merged. An advisory covering several CVEs expands into several findings | Transitive alias merging could let one acceptance silently cover another CVE. |
| D10 | Maven resolution goes through a loopback proxy in the builder that records 429/5xx | Failures can be swallowed inside syft. Counting them ourselves is what makes "incomplete never passes" reliable. **[unverified, phase 4]** |
| D11 | Destination is `registry.internal/<project>/<registry-alias>/<repo>` | `docker.io/x/y` and `quay.io/x/y` would otherwise collide. Docker Hub's official images lose `library/`, and names without a namespace are refused, never expanded: `busybox` and `library/busybox` would otherwise collide, and only one of them would match a trust policy. |
| D12 | OpenAPI first: `oapi-codegen` (chi) and generated TypeScript client | The UI can only use the public API. |
| D13 | `rules.next_run_at`, claimed with `FOR UPDATE SKIP LOCKED`, then advanced from *now* | A missed run is caught up exactly once. |
| D14 | Outbound connections refuse link-local and metadata addresses. Private ranges need an explicit admin flag | Registry URLs, redirects and auth realms are SSRF vectors. |
| D15 | Dependencies pinned by `go.sum`; images pinned by digest | See below. |
| D16 | OCI Sync sits **in front of** the internal registry, whatever it is. Every registry operation goes through regclient and the OCI Distribution API. A product's own API (Harbor's, for example) may only ever be an option, behind an interface, never required | No migration, and no lock-in to one registry. None is used today. |
| D17 | Admission attestations are **short-lived**: each expires after `OCISYNC_ATTESTATION_DAYS` (30) or at the end of the earliest accepted risk's last day, whichever is first, and is re-issued before that. A new one supersedes the old on record; nothing is deleted from the registry | Decided on 2026-12-11 (US-03). Kyverno checks one attestation per type and cannot tell which is newest among Notation signatures. An old one must therefore stop verifying by itself, and only its expiry does that. Cost: a revoked risk reaches clusters when the attestation that relied on it expires, and referrers grow with each renewal. |
| D18 | Risk acceptances are **VEX statements**. The requester picks the status: `affected` (the risk is accepted), `not_affected` with an OpenVEX justification, or `fixed`. Each is validated the same way. `under_investigation` is never chosen: an open request is exported with it. `GET /projects/{id}/vex` exports OpenVEX 0.2.0 or CycloneDX 1.6 VEX of the validated, unexpired entries and the open requests. Each admission attestation that relies on accepted risks comes with a signed OpenVEX in-toto attestation, named in its `vex` | Decided on 2026-12-11 (US-04). Other tools (Dependency-Track, Trivy) read the acceptances without a redesign. Trivy's `--vex oci` reads OpenVEX only as an in-toto attestation, so the referrer is one, signed like the admission attestation. Cost: one more referrer per renewal, and Trivy reads it unverified. |
| D19 | The SBOM is **CycloneDX JSON**, from syft; SPDX JSON is made as well only when `OCISYNC_SBOM_FORMATS` lists it. Each is attached to its platform image as a referrer, and the admission attestation names it by digest | Decided on 2026-12-11 (US-05). Dependency-Track and most tools read CycloneDX; the VEX export (D18) and the image page already use it. |
| D20 | **Two deployment targets, one image**: `deploy/compose/` and `deploy/helm/oci-sync/`. Compose is the development stack and, with every address outside in `.env`, a documented baseline for one host. OpenBao and its agent are in its `signing` profile; the default stack has no key service. Helm's getting started is a test-cluster quickstart (`deploy/helm/quickstart/`) that runs PostgreSQL, Zot and a directory next to the chart | Decided on 2026-12-11 (US-C1). The Compose OpenBao keeps raft storage and unseals itself rather than run `-dev`, which keeps everything in memory and would lose the signing key at every restart. Scheduling stays River periodic jobs (D13): there is no CronJob. |
| D21 | **Every service outside has a switch, off by default**: `OCISYNC_SIGNING_ENABLED`, `OCISYNC_LDAP_ENABLED`, `OCISYNC_EMAIL_ENABLED`, `OCISYNC_WEBHOOKS_ENABLED`, and the reserved `OCISYNC_OIDC_ENABLED` and `OCISYNC_DEPENDENCY_TRACK_ENABLED`, which refuse `true`. A setting of a service whose switch is off, or a switch without what it needs, stops startup. Signing is no longer switched in the interface: the builder writes its switch to `platform_settings` at startup and audits a change. Off, the SBOM, VEX and admission attestation are still pushed, unsigned, with `"signed": false`, and a backfill job signs them later by digest. Without a directory, the local administrator acts alone, its self-decisions audited as `evaluationMode`. `oci-sync init` makes an evaluation's state, a test-only key file included | Decided on 2026-12-11 (US-C2). `docker compose up` must need nothing but PostgreSQL and a registry, and a service that is off must never be contacted. A switch in the configuration, not the database, is what an operator can see and review. Cost: four-eyes risk decisions need the directory; the key file is for testing only. |
| D22 | **Malware gate with clamd** (US-06), off by default. A platform admin switches it on, and sets its limits, in Platform settings; the configuration only says where clamd is (`OCISYNC_CLAMD_ADDRESS`), and without it scanning cannot be switched on and clamd is never contacted. The builder streams each layer, decompresses it itself (gzip, zstd or plain tar) and sends each regular file to clamd with `INSTREAM`; nothing is unpacked to disk and libclamav is not linked. Results are kept per layer digest and are current while clamd has the database they were made with, or for a set time (24 h by default). Any detection blocks unless an override covers it: one project, layer, path and signature, with an expiry bounded as a High risk acceptance, under the four-eyes rule of risks. A skipped file is never clean: projects fail closed (*incomplete*) or open. The admission predicate v1 gains a `malware` gate and `malwareOverrides`, additively; the report is a referrer `application/vnd.ocisync.malware-report.v1+json` | Decided on 2026-12-12 (US-06). ClamAV is GPL: a TCP protocol keeps it a separate program, and a `Scanner` interface leaves room for other engines. Decompressing in the builder rather than in the scan child keeps Landlock's rules unchanged; the child gains no network. Unlike D21's switches, this one is in the interface (decided on 2026-12-12): it changes no trust, the builder reads it at each decision, and every attestation is issued again when it changes. Where clamd is stays in the configuration, as every address outside does. Rescanning at every database version, which freshclam changes hourly, would rescan every layer every hour. Cost: a layer is read twice when it is scanned for malware and analysed, from the cache. |
| D23 | **Docs as code**: the documentation is Markdown in `docs/content` (Diátaxis: getting started, guides, concepts, reference, security), built with Hugo and Docsy, both pinned, and published by `.github/workflows/docs.yml` to a `gh-pages` branch: `main` as `dev/`, each `vX.Y.Z` tag as a folder nobody changes afterwards, and a root `versions.json` for the version menu. References are generated: configuration from `config.Vars`, the table `Load` takes its defaults from; the API from `api/openapi.yaml` with Redoc, served from the site; the attestation's fields from its schema. Examples are files under `deploy/` and `examples/`, included by path and loaded by tests. This file stays off the site, as the maintainers' record; the concepts pages link to it. The README is a summary | Decided on 2026-12-13 (US-E1). A reference written by hand drifts; one generated from what the program reads cannot, and CI fails when it was not regenerated. One folder per version on a branch lets an old version's menu list the newer ones, which a site rebuilt per version cannot. Cost: Node and Hugo to build the docs, and the site's address is assumed to be the repository's GitHub Pages one unless `DOCS_URL` says otherwise. |
| D24 | **One enterprise root CA**: `OCISYNC_CA_FILE` (chart `ca.roots`, Compose `CA_FILE`) names a PEM bundle that every connection of every command trusts besides the system's CAs: PostgreSQL, LDAP, SMTP, Vault and AWS KMS for credentials, and everything that goes through `egress`. It is read once at startup into `internal/tlsroots`; a file with anything but certificates stops startup. A service's own CA (`OCISYNC_LDAP_CA_FILE`, a source registry's *Custom CA*, `sslrootcert`) still replaces both for that service | Decided on 2026-12-13, for enterprise use. Seven per-service settings were needed before, and PostgreSQL, KMS, webhooks and feed mirrors had none. Adding to, rather than replacing, the system's CAs keeps public registries working without a proxy. A per-service CA keeps replacing, so that a narrowed trust is not widened by the shared one. |

**D15, Trivy.** Trivy had a supply-chain compromise in March 2026
(GHSA-69fq-xp46-6x23, GO-2026-4919). The affected Go module range is
`>= 0.69.4, < 0.70.0`, so we require `>= 0.70.0`. The malicious 0.69.5 and
0.69.6 images were published on Docker Hub `aquasec/*`, a namespace this spec
uses for the DBs. The DB mirror job therefore accepts only the expected media
types, checks that schema and `updatedAt` move forward, stages before
promoting, and keeps the previous DB for rollback.

## 3. Conflicts in the requirements

Each resolution below was accepted on 2026-11-29. **Q** marks the ones that were put as explicit questions.

| # | Conflict | Resolution |
|---|---|---|
| C1 **Q** | "Sign if unsigned" means an image with an upstream signature carries no signature of ours. Admission must then trust every upstream identity, and our signature does not prove the gate passed. | **Always add our Notation signature** after the gate and keep upstream ones. Changed on 2026-12-01: a platform admin can turn signing off, see 85a. Changed on 2026-12-11: it is a configuration switch, off by default (D21). |
| C2 **Q** | "Digest unchanged" and "architecture filter": dropping platforms changes the index digest. Pushing the full index would ship unscanned platforms. | With a filter, push the selected **platform manifests**, unchanged. One platform: the tag points at it. Several: `tag-<arch>`. Without a filter, push the whole index and scan every platform. |
| C3 **Q** | Charts: "never render" and "trivy config": Trivy renders Helm templates to check them (confirmed in phase 6). | Allow an in-memory render with default values **inside the scan child only**. Output is discarded and never used to find images. |
| C4 **Q** | "Severity = highest reported by any source" and "NVD is enrichment only". If NVD counts, many distro-Low CVEs become blocking. | NVD sets severity **only when no detecting source gives one**. |
| C5 | Charts: "as-is, never modify" and "vendor subcharts": vendoring changes the archive. | Already vendored: push byte-identical. Otherwise vendor, mark it *repackaged*, and record both digests. |
| C6 | PKCS#11 needs cgo to load the vendor library, which a static distroless binary cannot do. | Optional `oci-sync-p11` sidecar on a Unix socket. The main binary stays static. |
| C7 | Auditors are read-only on all projects, but the audit log is in admin-only Platform settings. | Follow the visibility rule literally. Auditors get each project's risk register and per-entry audit trails. |
| C8 | Platform admins are not listed as able to see Project settings. | Changed on 2026-11-30: platform admins have an owner's rights in every project, settings included. Deciding on risks still needs the risk manager role. |
| C9 | KEV needs two risk managers, but a project may have one. | The entry stays pending and the project shows a warning. There is no bypass. |

## 4. Assumptions

Registry and network
1. "One-way link" means connections are opened only by the builder over HTTPS.
   It is not a hardware diode. Reading the mirrored DBs back needs responses.
2. The internal registry's namespaces already exist where it needs them (Harbor
   projects, GitLab groups, ECR repositories), and the builder has an account
   that can push.

Scanning and gate
3. Unrated findings are treated as High (fail closed). Configurable by platform.
4. A vulnerability DB older than its configured maximum makes a scan incomplete.
5. Unscannable components are reported but do not block. Policy can make them.
6. Chart misconfigurations are reported but do not block.
7. An OS finding reported only by OSV still counts, with its source shown.

Risk
8. Entry key: project, repository, CVE, package, installed version. A new
   package version needs a new entry.
9. Maximum acceptance: High 8 months (given), Medium and Low 12 months.
10. If an accepted CVE later enters KEV, its entry needs a second validation
    before further pushes. Images already pushed are untouched.
11. The requester can never validate, whatever roles they hold. The two KEV
    validators must be different people.
12. Validating the last blocking entry re-queues the image immediately.

Signing and cache
13. Re-signing after rotation adds a referrer by digest, with no re-pull. A
    reconcile job detects removed images so old keys can retire.
14. "Oldest" in the cache means pull time, not last use.
15. A cron window limits the proposed start. "Every 6 h" places its first run
    inside the window.

Identity and projects (added in phase 1)
16. A project's destination path is fixed at creation. Letting owners edit it
    would let them push into another project's path.
17. Platform admins can assign an owner to a project whose owner has left.
18. The break-glass account cannot be given project roles or be used as a
    requester. As a platform admin it has an owner's other rights.
19. Directory users are re-verified hourly. Access survives a directory outage
    for 24 hours, then stops. Users removed from the directory are disabled.
19a. A role can be given to a directory group: project roles by owners, platform
    roles by admins. Groups are matched on their DN, saved with each user at
    sign-in and at the hourly check, so leaving a group ends its roles within
    the hour. The highest role counts. A failed group search fails
    the sign-in or check like any directory error: a partial list would take
    access away without a reason. Groups never count as a project's last owner,
    and risk managers are always people, since a decision is personal.
20. Sessions last 12 hours, or 1 hour idle. API tokens last at most 365 days and
    cannot create other tokens.

Source registries (added in phase 2)
21. Connection settings are saved from a passed test, never from the form. A
    test is usable once, within an hour, by whoever ran it.
22. A stored credential is reused only if type, URL, method and username are
    unchanged. Otherwise a registry edit could be used to read it.
23. Upstream access is HTTPS only. A custom CA replaces the system CAs.
24. A registry's alias is fixed, because it is part of destination paths. Two
    registries cannot share a URL.
25. ECR and GCP authentication accept only real ECR and Google hosts. GCP token
    requests ignore the endpoint named in the key file.
26. The pull limit counts a sliding hour. Parallel pulls use leases, so a
    crashed builder cannot hold a slot for more than two minutes.
27. Behind a proxy, names are resolved by the proxy, so private addresses behind
    a name can only be refused there. Direct connections check every address.
28. Deleting a registry is blocked while any sync rule uses it.

Sync rules and schedules (added in phase 3)
29. Include and exclude patterns are standard RE2 and match anywhere in the tag
    unless anchored. Repository patterns must match the whole name.
30. A semantic version needs at least MAJOR.MINOR. Bare numbers and dates such
    as `20240101` are not versions, or they would outrank every release.
31. "Latest N" orders versions first, then other tags in natural order. It counts
    only tags that pass every other filter, including the maximum age.
32. A pinned tag is always selected, at its digest, whatever the other filters
    say. A filter with only pins selects only those. Classic charts cannot be
    pinned.
33. An image without a build date counts as old, so a maximum age excludes it.
34. A preview cannot check ages, because that costs pulls. It says so.
35. Limits: 500 tags per rule, 100 repositories per pattern, 500 rules per
    project, and at least 15 minutes between runs.
36. A due rule whose previous run is still going is skipped, not queued.
37. The pull window limits proposed times, not hand-written schedules. If the
    platform window is narrowed below a project's, the platform's applies.
38. Editing a rule does not move its next run unless the schedule changes.
39. Repository patterns need a registry that lists its repositories. Docker Hub
    does not.
40. Withdrawing a registry from a project keeps its rules. Their runs fail with
    the reason, without contacting the registry.

Scanning, cache and feeds (added in phase 4)
41. `pom.xml` files in an image are resolved with their whole tree. For archives,
    what they contain is the resolved tree: resolving each nested archive's own
    POM would report versions the application does not ship.
42. A POM that no Maven mirror has (404) is not a failure, because private
    artifacts are normal. Every other Maven failure makes the scan incomplete.
43. An image whose distribution is unknown or unsupported is incomplete. An
    end-of-life distribution is reported as unscannable and does not block.
44. One unparsable record rejects an OSV file. The last good version stays in use
    until it is too old, and scans are then incomplete.
45. A feed version is refused if it is older than the current one, dated in the
    future, empty, or has less than half the records.
46. Scanners use only the exact feed digest that was validated, whatever the
    internal registry's tags say.
47. Findings are keyed by source package for distributions, so one CVE in openssl
    is one finding and not one per binary package.
48. A blocked image is not pulled again. It is judged from its stored inventory
    until it passes, and then pulled for the push.
49. Scanners run in a child process confined by Landlock: no environment, no
    files but the image and the databases, no network but the Maven proxy. On
    kernels without Landlock scans fail, unless `OCISYNC_SCAN_NO_SANDBOX=true`.
    Network confinement needs kernel 6.7. Older ones rely on NetworkPolicy.
50. An architecture without a variant (`linux/arm64`) selects every variant.
51. Images above 20 GB, or 60 GB unpacked, are refused. Both are configurable.

Real data (added after the real-data check)
52. Debian's point release is ignored for OSV, whose records are per major
    release. OSV cannot evaluate RPM distributions from an inventory, so for
    those Trivy is the only source. If Trivy is off, such images are incomplete.
53. A notice that only groups per-CVE records (USN, DSA) adds nothing of its own.
    Checked on 102 real findings: all were false positives. A notice without any
    CVE is kept, is unrated, and therefore blocks.
54. Scores that Debian, Ubuntu and Alpine records pass on count as reported by
    OSV. `ignoreCopiedScores` makes them count no more than NVD's. It loosens the
    gate and is off.
55. A changed scanner version, rating policy or database outdates stored scans.

Risk acceptance (added in phase 5)
56. An entry stops covering a finding that became more severe, or known
    exploited with only one validation. Images already pushed are untouched.
57. The second risk manager validates or rejects, and cannot adjust.
58. Rejecting a validated entry revokes it. A rejected renewal does not.
59. An entry is valid through the end of its last day, in UTC. Months never spill
    into the next one.
60. A request nobody decided before its date is withdrawn when a new one comes.
61. Eight months for High, and the second manager for KEV, cannot be loosened
    even by the platform.
62. The validation that leaves nothing blocking queues the rule. Earlier ones do
    not. If the rule is running, it runs again within minutes.
63. A blocked image is announced once, and again only if it gets worse.
64. Acceptance is per ecosystem as well: the same name and version in npm and
    PyPI are two risks.

Signing, trust and push (phase 6):

65. Keys are configured per key service on the builder (`OCISYNC_SIGN_*`). The
    database holds references and certificates, never keys.
66. A key's validity is that of its certificate chain. There is no second,
    hand-entered validity that could disagree with it.
67. PKCS#11 runs in a sidecar (C6) on a Unix socket only its own user can open.
68. A rotation locks out pushes for a moment, so an image is never signed with a
    key that was retired while it was being signed.
69. Signing again after a rotation first verifies the old key's signature in the
    registry. A database row alone never makes a key vouch for content.
70. A retired key cannot become active again. It can be added as a new key.
71. Our signature is on what gets a tag: the index, or each selected platform.
    Platforms inside a signed index carry no signature of their own.
72. Upstream signatures are verified on the digest the tag resolved to, offline.
    Sigstore's trusted root is pasted into the policy and never downloaded, so
    it must be updated by hand when Sigstore rotates its own keys.
73. Cosign keyless needs the transparency log's promise and the certificate's
    proof of logging. Cosign keys need neither. Revocation lists and OCSP are
    not asked: they would connect wherever a certificate says.
74. Of what upstream attached, only signatures and Sigstore bundles travel along,
    and only if they hold nothing else. The rest is content nobody scanned.
    Attestations inside an index stay only if they are pure in-toto documents.
75. "Verify sample" tries up to five different repositories in scope. A required
    policy must fit them all; an audit policy at least one. It needs something
    synced in scope, so a policy cannot be made before the first run.
76. A trust policy that changes applies to images pushed before, at their next
    run. They are not removed; nothing in the internal registry ever is.
77. An image already in the internal registry with the same digest, policies and
    signature is not pulled, signed or pushed again, and adds no history row. A
    refusal is recorded when it differs from the previous one.
78. With several platforms selected, tags are `tag-arm64`; `tag-arm64-v8` or
    `tag-linux-arm64-v8` only where shorter ones would collide.
79. A classic chart has no signature we can verify: `.prov` files are GPG. A
    required policy in its scope therefore blocks it.
80. Like Helm, a dependency counts as vendored if a chart of that name is in the
    archive. Missing ones come only from registries the project may use, pinned
    by the lock file, and are verified like charts of their own.
81. A chart is checked when it is pushed. Its author can hide a finding with a
    comment in a template; since findings never block, nothing depends on it.
82. `trivy-checks` is optional. Without it, or when it does not compile, charts
    are checked with the scanner's own checks. It never makes a scan incomplete.
83. The internal registry must store Docker-format manifests (Zot:
    `http.compat: ["docker2s2"]`). Converting them would change the digest.
83a. Changed on 2026-12-11 (US-01): the Referrers API is no longer required.
    Without it, referrers are listed in the OCI 1.1 fallback tag,
    `sha256-<hex>`: an index that each writer reads, changes and writes back, so
    two writers at once can drop each other's entry. Guards: the builder writes
    one subject at a time; after every write it reads the list back from the
    registry, and puts the manifest again, up to three times, until it is
    listed. A signature that is not listed fails the push, and nothing is
    tagged. What the guards cannot stop: another tool (cosign, notation, a
    replication job) rewriting the same tag at the same moment, and tag
    immutability on `sha256-*`.
84. Expiry warnings are in the API, a metric and the log. There is no platform
    mailing list to send them to.
85. Kyverno cannot pin the signer's name, only the CA. The CA that issues signing
    certificates should issue nothing else.

85a. Signing is a switch of the builder's configuration, off by default (D21;
    until 2026-12-11 a platform setting, on by default). Off leaves out only our
    signatures: the gate, its second evaluation before the tag, and trust
    policies stay. The builder records it at startup under the lock that a
    rotation takes, so a push finishes under the setting it was decided with, or
    is tried again. Nothing is signed while it is off, re-signing included. When
    it is on again, the backfill signs what was admitted unsigned, by digest,
    without the gate: the gate already passed it, and what it relied on is
    checked again by the attestation's renewal.

Interface, dashboard, search and firewall allowlist (phase 7):

86. The API serves the interface from the same port. It is embedded, and the
    browser is told to load and call nothing else. `connect-src` and
    `script-src` are this server only, without inline code or `eval`.
86a. Swagger UI is embedded as well, in a file that only its page loads. It works
    under the same policy, so it contacts no validator and runs no generated code.
    The specification needs a sign-in, like everything else. "Try it out" can do
    what its user can, and nothing more. It is not held to WCAG: it is not ours.
87. Hiding what a user may not do is a convenience. Every check is the API's. The
    interface uses only the public API.
88. "Critical" and "High" on the dashboard count distinct findings in current
    versions, accepted or not. The trend adds up per image what its scan said on
    that day, so a package in ten images counts ten times there.
88a. Someone with several projects starts on an overview of all of them. It
    adds up each project's dashboard, which it gets from the same API, so a
    finding in two projects counts twice there, and says so. Archived projects
    are left out of the sums. With one project, the start is its dashboard.
89. The trend reaches back 30 days. Scans are kept for 90.
90. Search finds projects, rules, images, digests and accepted risks by part of
    their name, and images with a vulnerability by its whole identifier. An
    administrator finds the content of every project.
91. The allowlist lists registries and databases that are enabled. The builder
    reports what it is configured with at every start, and which hosts it really
    contacted after every mirror run. A host is marked as seen, configured or
    only documented, and the list says where it may still be incomplete.
92. The allowlist does not cover LDAP, SMTP, webhooks and the database: they are
    inside your network, and webhooks are stored encrypted.
93. All times are shown relative, and in UTC as their title. Schedules are UTC.
94. Session cookies are invisible to scripts. Tokens are shown once and not kept.
95. Only assets are compressed, not answers: those may mix secrets with input.
96. Node is needed to build, never to run. `make binary` without `make web` gives
    a server with the API only, and says so when it starts.

Deployment (phase 8):

97. Secrets are made by the operator and mounted as files. The chart never holds
    one, and the API, the builder and the migration each get their own.
98. The chart refuses values it does not know. Without addresses for PostgreSQL
    and the internal registry it does not render: an empty destination in a
    NetworkPolicy would mean everywhere.
99. The builder's volume is a claim of its own, because a StatefulSet's template
    can never change. A file lock keeps a second builder out.
100. Databases are fetched at the first start and after downtime, not only at the
    next full six hours.
101. Usernames with characters that mean something in an LDAP filter are refused,
    although they are escaped: GLAuth 2.4 undoes the escaping.
102. docker-compose is for development. Every container can read its secrets.
103. US-03: every image OCI Sync admits gets an in-toto Statement v1 of predicate
    type `https://github.com/oci-sync/oci-sync/attestation/admission/v1`, whose
    schema is `docs/attestation/admission-v1.schema.json`. It is attached as a
    referrer before the tag, like the signature (D8). It is signed with
    Notation, as a DSSE envelope in a Sigstore bundle (cosign), or both. The
    company key is the platform's active signing key, wherever it is kept.
104. With signing off (85a), attestations are still issued and renewed, unsigned,
    with `"signed": false` and no key. A cluster that requires a signed one does
    not admit those images; the backfill issues signed ones, which supersede them.
105. cosign verifies a key's signature as ECDSA P-256 with SHA-256, and RSA
    only as PKCS#1 v1.5, while OCI Sync signs with RSA-PSS. With the cosign
    format on, the builder refuses any active key but ECDSA P-256.
106. "Applied policy version" is a digest: SHA-256 of the project's effective
    risk policy and of the trust policies that applied, both included. Rule
    versions are numbers. "Approver" is a list: a KEV entry needs two.
107. Re-issuing decides again on the findings recorded at admission, with the
    accepted risks as they are now. A rescan that finds more does not change an
    attestation; it blocks the next push, as before.
108. A risk that expires or is revoked makes the next attestation say
    `admitted: false`, signed and superseding the previous one. That one is not
    renewed. It is admitted again only by a new acceptance.
109. A re-issue is checked hourly, after a risk decision, and after a key
    rotation. It is due when an accepted risk ends or changes, when the key
    changed, and in the last tenth of the lifetime (from 1 to 72 hours).
110. Kyverno 1.17 to 1.20 fails a Notation attestation check when an image has
    more than 50 referrers of that type. At 30 days that is years of renewals;
    at 1 day, about seven weeks. Kyverno tries Notation referrers in the
    registry's order and keeps the first that verifies, so a superseded one
    that has not expired may still be the one it reads.

111. The image in a VEX statement is `pkg:oci/<last path segment>?repository_url=<registry>/<destination>`,
    without a digest: an entry covers its package version in every tag of the
    repository. Trivy and go-vex match a purl without a version to any version.
112. The packages are purls from the SBOM of the images where the finding is,
    without qualifiers or subpath: syft and Trivy write `distro` differently,
    and a VEX qualifier must be a subset of the scanner's. An OS finding names
    the source package, so it lists every binary package built from it. An
    entry from before US-04 has none; its export builds one from the finding.
113. Neither format has approvers or an expiry. OpenVEX has them in
    `status_notes`; CycloneDX in `analysis.detail` and the `oci-sync:expires`
    property. `affected` gets an `action_statement` from the treatment; in
    CycloneDX it is `exploitable`, with `will_not_fix`, `workaround_available`
    or `update`.
114. Only `affected` can be mitigated or wait for a fix: a statement that is not
    affected or fixed is accepted as it is. Not affected can still name
    mitigations, as `inline_mitigations_already_exist` does.
115. Trivy reads the first OpenVEX referrer the registry lists and verifies no
    signature, so after a renewal or revocation it may read an older one. It
    hides `not_affected` and `fixed` only. The admission attestation remains
    what a cluster checks.
116. How Dependency-Track matches the exported packages to its own components
    is not verified.
117. The SBOM formats apply when an image is analysed. An image analysed
    before a change keeps the SBOMs it has, and a push attaches only those
    that are asked for now. Older images may still have an SPDX one stored; it
    can be downloaded, and is no longer attached.
118. The Compose OpenBao Agent signs in with an AppRole that may only sign,
    and writes the builder's token to `state/agent/token`, which the builder
    reads before each signature. The builder reads it only with
    `SIGNING_ENABLED=true`, which `./dev.sh up signing` sets.
119. The quickstart's services keep their data in `emptyDir` and are not
    hardened beyond the restricted Pod Security standard. It assumes the
    namespace `oci-sync` and the release name `oci-sync`.
120. US-C2: the evaluation's state (certificates, passwords, the HPKE pair, a
    test-only signing key and its chain) is made once by `oci-sync init`, which
    never replaces a file. The evaluation key is a PEM file the builder reads
    for each signature; its CA is made with it and its private key is not kept.
121. Without a directory, the local administrator may own projects and decide on
    its own risk requests, a known exploited CVE included, alone. Each such
    decision is audited with `evaluationMode`. With LDAP on, four eyes return.
122. A backfill signs the pushed tags of every admitted image that no live key
    of ours signed, and re-issues its unsigned attestations. One runs at a time;
    it stops when signing is turned off or the active key changes, and can be
    started again: what it signed stays signed.
123. US-06: the malware gate runs after the vulnerability gate passes, on every
    platform; a platform whose layers are not cached is pulled for it, unless
    every layer's result is current. Before the tag it is decided again, in the
    push transaction, with the overrides as they are then (`FOR SHARE`).
124. An override names the layer digest, not the image: it lets the same file
    through in every image of the project that has that layer, and nothing else.
    Overrides are not VEX: VEX is about vulnerabilities.
125. The attestation's `malware` gate is decided again at each renewal, on the
    newest results: a rescan that finds something, or an override that ends or
    is revoked, makes the next attestation `"admitted": false`, within the hour.
    `validUntil` is bounded by the earliest override expiry, as by risks.
126. clamd's own limits (`MaxScanSize`, `MaxFiles`, recursion) are its
    configuration. What it leaves out of an archive it does not report, unless
    `AlertExceedsMax`; OCI Sync cannot see it. The README says so.
127. The ClamAV image starts as root to own its volume: the chart's ClamAV pod
    meets the *baseline* standard, not *restricted*. Every OCI Sync pod still
    meets *restricted*.
128. Malware scanning switched on in the interface takes effect without a
    restart, so the builder's startup check of clamd does not cover it: the API
    refuses to switch on while the builder has no clamd, or while its last check
    (every 15 minutes) failed. A clamd that fails after that makes images
    *incomplete*, or pushed with a warning where a project fails open.

## 5. Data model

| Area | Tables |
|---|---|
| Identity | `users`, `sessions`, `api_tokens`, `platform_roles`, `project_members`, `risk_manager_assignments` |
| Projects | `projects`, `project_policies`, `project_registries`, `notification_settings` |
| Registries | `registries`, `secrets` (ciphertext), `registry_tests`, `registry_hosts`, `tag_cache`, `pull_log`, `pull_slots` |
| Rules | `rules`, `rule_versions`, `sync_runs`, `sync_items` |
| Artifacts | `images`, `image_manifests`, `sboms`, `scans`, `sync_item_images` |
| Vuln data | `vuln_feeds`, `cve_enrichment` |
| Risk | `risk_entries` (with the packages' purls in `components`), `risk_assessments` (with the VEX `status` and `vex_justification`) and `risk_decisions` (append-only), `risk_reminders`, `notification_settings`, `notifications` |
| Malware | `malware_scans` (newest result per layer), `malware_engine` (clamd's database and counters), `malware_overrides`, `malware_override_decisions` (append-only) |
| Trust | `signing_keys`, `signing_tests`, `trust_policies`, `trust_tests`, `pushed_tags`, `signatures`, `push_history` (append-only), `attestations` (append-only: marked as superseded once, never deleted; with the OpenVEX referrers issued with each) |
| Cache | `cache_images`, `cache_blobs`, `cache_image_blobs`, `cache_stats` |
| Interface | `builder_endpoints` |
| Audit | `audit_log`: append-only, before/after JSONB. The app role has no UPDATE or DELETE grant |

Entry states: `pending`, `pending_second`, `validated`, `rejected`,
`superseded`. **Expired is computed from the date**, so no late job can leave
an expired entry valid.

## 6. Repository layout

```text
oci-sync/
├── cmd/
│   ├── oci-sync/             api | builder | migrate | scan-child
│   └── oci-sync-p11/         optional PKCS#11 sidecar (cgo)
├── api/openapi.yaml          source of truth for server + TS client
├── internal/
│   ├── config/  telemetry/   env config, its variable table; slog, metrics, health
│   ├── version/              set at build time; named in attestations
│   ├── db/                   migrations/, queries/, sqlc output
│   ├── auth/                 LDAP, break-glass, sessions, tokens
│   ├── authz/                role matrix; deny by default
│   ├── audit/                same-transaction audit writer
│   ├── httpapi/              chi handlers implementing the OpenAPI spec
│   ├── project/  policy/     projects; stricter-only overrides
│   ├── secrets/              Vault transit / KMS envelope encryption
│   ├── egress/               proxy, CAs, SSRF guard, host recorder
│   ├── registry/             regclient, tests, tag cache, limits, ECR/GCP
│   ├── target/               writes to the internal registry
│   ├── rules/                tag filters, RE2, preview, regex suggestion
│   ├── schedule/             cron proposal, window, dispatcher
│   ├── jobs/                 River workers and periodic jobs
│   ├── pipeline/             resolve, pull, scan, gate, sign, push, charts
│   ├── cache/                OCI layout, quota, retention, eviction
│   ├── scan/                 child protocol, syft/, trivy/, osv/, merge/
│   ├── vulndb/               mirror job, NVD, KEV, EPSS
│   ├── maven/                loopback proxy
│   ├── gate/                 pure decision function
│   ├── risk/                 assessment, matrix, workflow, inbox, export
│   ├── signing/              Notation signers, DSSE, key services, exports
│   ├── attest/               admission attestations: statement, expiry, renewal
│   ├── trust/                offline cosign and Notation verification
│   ├── firewall/             allowlist generator
│   ├── notify/               email, webhook, reminders
│   └── ui/                   go:embed of web/dist
├── web/                      React + TypeScript + shadcn/ui + Tailwind
├── deploy/
│   ├── helm/oci-sync/
│   └── compose/              PostgreSQL, Zot x2, OpenBao, GLAuth, mail
├── examples/                 sync rules, trust and risk policies, Kyverno
├── test/e2e/                 testcontainers suite
├── docs/                     the site: content/ (Markdown), layouts/, hugo.yaml;
│                             design.md; attestation/ holds the predicate's schema
├── Dockerfile  Makefile  sqlc.yaml  go.mod
└── README.md
```

`gate`, `rules`, `risk`, `policy`, `authz`, `attest` and `scan/merge` are pure: no I/O,
table-driven tests. They hold the decisions that must not be wrong.

## 7. Phases

| Phase | Done when |
|---|---|
| 0 Spike | regclient, syft, trivy, osv-scanner, notation, cosign and Helm **link into one `CGO_ENABLED=0` binary** |
| 1 Core | Role matrix test covers every route; audit rows are written in the same transaction |
| 2 Registries | Test connection works against Zot and a Helm repo; secrets are never returned |
| 3 Rules | Filter engine property tests; dispatcher catch-up and leader tests |
| 4 Pipeline | Pull, scan and cache against fixtures; Maven 429 makes a scan incomplete |
| 5 Risk | Workflow tests: self-validation, KEV second manager, expiry |
| 6 Signing | Push keeps the digest; signature verifies; blocked and unblocked e2e pass |
| 7 GUI | All section 10 pages; axe accessibility checks; phone layout |
| 8 Deploy | Helm install on kind, compose, README, examples |

**Phase 0 result.** One conflict: osv-scalibr needs `glob.Glob`, which
`gobwas/glob` removed in v1.0.0, while Trivy and OPA need >= v1.0.0. A one-line
shim in `third_party/glob` fixes it. Everything then links into one static
binary of about 182 MB. The two-binary fallback was not needed. Re-check with
`make linkcheck` after every dependency update.

**Phase 1 result.** Auth, roles, projects, audit log and REST API are done.
Tests run against PostgreSQL as the restricted service role.

**Phase 2 result.** Source registries, write-only credentials, connection tests,
tag cache, limits and the builder role are done. Tested against real Zot,
including its Referrers API. ECR, GCP and Vault are tested against local fakes
only; AWS KMS is not tested.

**Phase 3 result.** Rules, the filter engine, versions, previews, schedules, the
dispatcher and the first stage of a run (resolve and pin) are done. A run ends
as `resolved`, with its tags and digests in `sync_items`. Nothing is pulled,
scanned or pushed until phases 4 to 6. The architecture filter is stored and
validated, and applied in phase 4.

**Phase 4 result.** Pull, cache, SBOM, scan, merge, gate, rescan and the database
mirror are done. Nothing is accepted until phase 5, so every Critical or High
blocks. What passes waits in the cache for phase 6. Charts end as `unsupported`
until phase 6. Verified: D5 and D10 are needed, and both work.

Silent failures in the libraries, each covered by a check and a test:

| Library | What it does silently | Our check |
|---|---|---|
| osv-scanner | Reports no vulnerabilities when its database is missing | Every ecosystem needs its database |
| osv-scanner | Drops records it cannot parse | The mirror parses every record first |
| osv-scanner | Misses Debian packages named differently from their source | Looked up by source package |
| syft | Reads a 429 from Maven as a POM | Recording proxy (D10) |
| syft | Does not resolve `pom.xml` in images by default | Cataloger enabled |
| Trivy | Skips unknown and unsupported distributions | Checked before matching |
| Trivy | Excludes every package if one option is left empty | Option set, tested |
| Trivy | Leaves every finding unrated if another is left empty | Option set, tested |
| Trivy | Reports the Java database as fine on the second check | Opened once, up front |
| Trivy | Sends digests of unknown executables to a public server, even offline | Handler disabled, network confined |

**Real-data check.** Real feeds (2.4 million OSV and 433,443 NVD records) and 12
public images: Alpine, Debian, Ubuntu, Rocky, Alma, UBI, nginx, Node, Python,
Tomcat, Traefik and PostgreSQL. Compared with the Trivy command line, built from
the same source, on the same images and database: none of its 5,444 findings is
missing, and none is rated lower. Peak memory: 2.3 GB per scan, 0.9 GB for the
mirror. First mirror 4.2 GB, next one 1.4 GB. Found and fixed: no retry on dropped
downloads; no OSV match on Debian point releases; USN notices attributed to every
package; OSV blind to archives Trivy knows by hash; RPM images passing unevaluated
when Trivy is off; old scans kept after a scanner upgrade.

**Phase 5 result.** Inbox, assessments, validation, renewal, policies, register
(CSV and PDF), email and webhook notifications, reminders, and the gate's use of
it all. Verified end to end on a real image.

**Phase 6 result.** Signing keys, rotation, trust policies, push, push history,
charts and exports. Tested with a real Zot and a real OpenBao transit engine
whose token may only sign. Judged by independent tools, built from source: the
`notation` CLI accepts what was pushed with nothing but our export, and rejects
another CA; `cosign` signatures in both of its formats are recognized; `helm`
pulls and renders the charts, and an already vendored one is byte-identical.

More silent or surprising library behaviour, each covered by a check and a test:

| Library | What it does | Our check |
|---|---|---|
| cosign | Its claim verifier looks at the digest only, not at the payload's type | Type checked |
| Trivy | Skips a chart that does not render, and reports no finding | Rendered first; marked unchecked |
| Trivy | One check that does not compile disables the whole bundle | Falls back to its own checks |
| notation-go | Asks OCSP and CRL servers named in the certificate | Revocation check off |
| ORAS | Writes signatures to a fallback tag when the API is missing | Replaced by regclient (D16); every referrer is read back (83a) |
| Zot | Refuses Docker-format manifests by default | Clear message, documented |

Not tested: AWS KMS and Azure Key Vault (local fakes only), a real HSM behind the
PKCS#11 sidecar, keyless signatures made by the public Sigstore, Harbor, and
Kyverno or Ratify in a cluster.

**Phase 7 result.** Every page of section 10, in light and dark, on desktop and
phone. 125 tests in a real browser (Chromium 147) against the real API, builder
and scanners: every page and dialog passes axe (WCAG 2.2 AA), never scrolls
sideways at 390 px, logs no error and contacts no other server; nine flows do what
people do, from sign-in to a risk validated by two managers. On the phase 5 data
(1,459 open findings) every page shows in about 100 ms. Run them with
`OCISYNC_UI_SERVE=/tmp/ui.json go test -run TestServeUI ./internal/httpapi` and, next
to it, `OCISYNC_UI_SERVE=/tmp/ui.json CHROMIUM=<path> npm run e2e` in `web/`.

`govulncheck` reports one reachable issue: GO-2026-6905, a panic in the reader of
`.deb` archives that syft uses, without a fix so far. A hostile image cannot use it
to pass or to harm the builder: scanners run in a child, and a test covers it.

Not tested: Safari and Firefox, and screen readers by hand.

**Phase 8 result.** Dockerfile, Helm chart, compose, alerts, examples, README and the
end-to-end test. No container runtime was available, so:

| Part | Verified | Not verified |
|---|---|---|
| Image | Every build step replayed on the exact build context, with Node 24 and Go 1.27.4; amd64 and arm64 build | The image itself |
| Chart | Applied to real API servers 1.30 and 1.37 with the `restricted` standard enforced, upgraded and back; policies evaluated; README values rendered | Running on a cluster, NetworkPolicy enforcement |
| Compose | Loaded by compose's own library; the setup script run with real OpenBao, Zot and GLAuth | Starting it |
| End to end | Run as processes with real PostgreSQL, Zot, OpenBao and GLAuth | The testcontainers variant compiles and never ran |
| Alerts | promtool: each fires on its condition and is quiet otherwise | |
| Examples | Accepted by the API schema and the validators; the admission policy on a real API server | Kyverno and Ratify in a cluster |

Found and fixed by it: the first databases came only after up to six hours; two
builders could share a volume; registry hosts in compose without a dot, which are
refused; OpenBao 2.7 without file storage; an example rule that selected nothing; `npm test` on Node 24, which the image pins.

VEX Hub, optional in the requirements, is not implemented.
