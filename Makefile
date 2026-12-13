export CGO_ENABLED = 0
# What attestations say issued them.
VERSION ?= dev

.PHONY: build web generate test linkcheck image e2e e2e-local registries alerts docs-config docs-deps docs-serve docs-check
build: web
	$(MAKE) binary

# Node is needed only here. The result is embedded in the binary.
web:
	cd web && npm ci && npm test && npm run build

.PHONY: binary
binary:
	go build -trimpath -ldflags='-s -w -X ocisync/internal/version.Version=$(VERSION)' -o bin/oci-sync ./cmd/oci-sync

# Needs sqlc v1.31.1 and oapi-codegen v2.8.2 on PATH.
generate:
	sqlc generate
	oapi-codegen -config internal/httpapi/oas/config.yaml api/openapi.yaml
	cd web && npm run generate

# OCISYNC_TEST_DATABASE_URL must point at a throwaway PostgreSQL superuser.
# Set OCISYNC_TEST_ZOT to a Zot binary to also test against a real registry.
test:
	go vet ./...
	OCISYNC_TEST_REQUIRE_DB=1 go test ./...

# Also applies the chart to a real API server if OCISYNC_TEST_KUBE names a directory
# with etcd, kube-apiserver and kubectl.

# Needs a container runtime with BuildKit.
image:
	docker build -t oci-sync:dev .

# The whole platform against real services: in containers, or as processes with
# OCISYNC_TEST_ZOT, _BAO, _GLAUTH and _DATABASE_URL where there is no Docker.
e2e: image
	go test -count=1 -tags e2e -timeout 20m ./test/e2e

e2e-local: binary
	OCISYNC_E2E=local OCISYNC_E2E_BINARY=$(CURDIR)/bin/oci-sync go test -count=1 -tags e2e -timeout 20m ./test/e2e

# The push path against real registries: Zot, with the Referrers API, and
# Distribution, without. Needs Docker with compose.
registries:
	go test -count=1 -tags registries -timeout 15m ./test/registries

alerts:
	promtool check rules deploy/helm/oci-sync/files/alerts.yaml
	promtool test rules deploy/alerts_test.yaml

# Proves every scanner and registry library links into one static binary.
linkcheck:
	go build -trimpath -tags linkcheck -ldflags='-s -w' -o bin/linkcheck ./internal/linkcheck/cmd
	./bin/linkcheck

# The documentation site, docs/: Hugo and Docsy, pinned in docs/package-lock.json
# and docs/go.mod. Needs Node and Go. See CONTRIBUTING.md.

# The configuration reference, made from internal/config/vars.go.
docs-config:
	go run ./internal/config/docgen docs/content/reference/configuration.md

docs-deps:
	cd docs && npm ci

# A preview at http://localhost:1313, rebuilt at every change.
docs-serve: docs-deps docs-config
	cd docs && npm run hugo -- server

# What CI checks: the generated reference is committed, the site builds without
# an error or a warning, the Markdown is clean, and every link works (needs lychee).
docs-check: docs-deps docs-config
	git diff --exit-code -- docs/content/reference/configuration.md
	cd docs && npm run hugo -- --cleanDestinationDir --panicOnWarning --printPathWarnings --printI18nWarnings --baseURL / --destination public
	cd docs && npm run lint
	lychee --no-progress --config docs/lychee.toml --root-dir "$(CURDIR)/docs/public" 'docs/public/**/*.html'
