# Contributing to OCI Sync

Thank you for helping. This page explains what a contribution needs before it
can be merged.

## Ground rules

- **English only.** Code, comments, commit messages, UI text, errors, logs,
  API and documentation are all written in English.
- **No company-specific content.** Don't commit names, paths, domains or
  settings that belong to one organization. Make them configurable, and use
  reserved names such as `registry.internal` or `*.example` in examples.
- **License headers.** Every new source file starts with an SPDX header in
  the file's comment syntax:

  ```go
  // SPDX-License-Identifier: Apache-2.0
  ```

  Generated files (sqlc, oapi-codegen, openapi-typescript) and code under
  `third_party/` keep their own headers.

## Developer Certificate of Origin (DCO)

OCI Sync is licensed under the [Apache License 2.0](LICENSE). We don't ask
for a contributor license agreement. Instead, every commit must be signed off
under the [Developer Certificate of Origin 1.1](https://developercertificate.org/).
By signing off, you certify that you wrote the change, or otherwise have the
right to submit it under the project's license.

You sign off by adding a `Signed-off-by` line with your real name and email
to the commit message. `git commit -s` does this for you:

```sh
git commit -s -m "Explain what the change does"
```

```
Explain what the change does

Signed-off-by: Jane Doe <jane.doe@example.com>
```

A CI check rejects a pull request if any of its commits lacks a
`Signed-off-by` line. To fix commits you've already made:

```sh
git commit --amend -s --no-edit     # the last commit
git rebase --signoff main           # every commit on your branch
git push --force-with-lease
```

## Signed commits

Please also sign your commits cryptographically, with a GPG or SSH key that
you have added to your GitHub account, so that each commit can be traced to
its author. GitHub then shows it as *Verified*.

```sh
git config --global gpg.format ssh                        # or leave the default for GPG
git config --global user.signingkey ~/.ssh/id_ed25519.pub
git config --global commit.gpgsign true
```

See GitHub's guide to [signing commits](https://docs.github.com/en/authentication/managing-commit-signature-verification/signing-commits).
Sign-off (`-s`) and signing (`-S`) are different: the DCO check requires the
first, and we ask for the second.

## Building and testing

Go 1.27, Node 24. Node is needed to build and never to run.

```sh
make build         # web interface and one static binary, bin/oci-sync
make test          # needs OCISYNC_TEST_DATABASE_URL, a throwaway PostgreSQL superuser
make e2e           # the whole platform in containers
make e2e-local     # the same as processes, where there is no Docker
make registries    # the push path against Zot and Distribution, in compose
make image         # oci-sync:dev
make alerts        # checks the alert rules with promtool
make generate      # after changing api/openapi.yaml or internal/db/queries
cd web && npm run check && npm test
```

Tests use real services where the environment names them: `OCISYNC_TEST_ZOT`, `_BAO` and
`_GLAUTH` (binaries), and `_KUBE` (a directory with `etcd`, `kube-apiserver` and
`kubectl`). Without them those tests are skipped. For a development stack with an
upstream registry, a directory, a mailbox and OpenBao, see
[deploy/compose](deploy/compose/README.md#development).

The API is described in [api/openapi.yaml](api/openapi.yaml), and the interface uses
nothing else.

## Documentation

The documentation site is written in Markdown in [docs/content](docs/content), built
with [Hugo](https://gohugo.io) and the [Docsy](https://www.docsy.dev) theme, and
published to GitHub Pages: `main` as `dev`, and each `vX.Y.Z` tag as a version of its
own. **A pull request that changes what users can see updates the documentation in the
same pull request**: the template asks.

```sh
make docs-serve    # preview at http://localhost:1313, with Node and Go
make docs-config   # after changing a variable in internal/config/vars.go
make docs-check    # what CI runs: the generated reference, a strict build, lint, links
```

- **Generated, never copied.** The configuration reference is generated from
  `internal/config/vars.go`, the table the program reads its defaults from: run
  `make docs-config` and commit the result, or CI fails. The API reference renders
  `api/openapi.yaml`, and the attestation reference reads its JSON schema.
- **Examples are files.** A Compose file, Helm values, a Kyverno policy or a trust policy
  shown in the documentation is a file under `deploy/` or `examples/`, which tests load,
  shown with `{{< include file="deploy/..." >}}`. Link to a file of the repository
  with `{{< repo "path" >}}`: both fail the build when the file is gone.
- **Structure** ([Diátaxis](https://diataxis.fr)): `getting-started/` to install,
  `guides/` to do one thing, `concepts/` to understand, `reference/` to look up,
  `security/` for OCI Sync's own security.
- **Diagrams** are [Mermaid](https://mermaid.js.org), in the Markdown.
- Hugo, Docsy, Redoc and markdownlint are pinned in `docs/package-lock.json` and
  `docs/go.mod`, and Dependabot keeps them current.
