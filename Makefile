.PHONY: build cli cli-cross build-all run test test-pg test-all test-golden-update capture-sdk pg-up pg-down lint fmt tidy tailwind
.PHONY: docker-build agent agent-cross agent-docker-build e2e fuzz

BIN := bin/kissops
CLI := bin/kissops-cli
AGENT_BIN := kissops-agent
AGENT_VERSION ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
PKG := ./...

# Build provenance for the server binary, injected at link time: .dockerignore
# excludes .git/, so debug.ReadBuildInfo() reports no vcs.revision in any
# container build — see internal/app/version.go.
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
BUILDTIME ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
GO_LDFLAGS = -X github.com/zone33hq/kissops/internal/app.Version=$(VERSION) \
             -X github.com/zone33hq/kissops/internal/app.Commit=$(COMMIT) \
             -X github.com/zone33hq/kissops/internal/app.BuildTime=$(BUILDTIME)


# Local image tags. Publishing is .github/workflows/release.yml: a version tag
# pushes ghcr.io/zone33hq/kissops.
IMAGE_TAG ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
LOCAL_IMAGE := kissops:$(IMAGE_TAG)

# kissops — the server (HTTP, ingest, UI, workers) and its admin subcommands.
build:
	CGO_ENABLED=0 go build -ldflags="$(GO_LDFLAGS)" -o $(BIN) ./cmd/kissops

# kissops-cli — the remote client: monitoring as code (kissops-cli apply) and
# kissops-cli mcp. Single static binary; CI fetches it from the server.
cli:
	CGO_ENABLED=0 go build -o $(CLI) ./cmd/kissops-cli

# Cross-compile static kissops-cli binaries: linux for CI runners, darwin for
# developer machines. Same four names the server serves at /dl/<name>.
cli-cross:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o bin/kissops-cli-linux-amd64 ./cmd/kissops-cli
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="-s -w" -o bin/kissops-cli-linux-arm64 ./cmd/kissops-cli
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -ldflags="-s -w" -o bin/kissops-cli-darwin-amd64 ./cmd/kissops-cli
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -ldflags="-s -w" -o bin/kissops-cli-darwin-arm64 ./cmd/kissops-cli

build-all: build cli agent

# KissOPS Vitals Agent — single static Linux binary, zero cgo.
# Override AGENT_VERSION at build time to embed a release tag.
agent:
	CGO_ENABLED=0 go build \
		-ldflags="-s -w -X main.Version=$(AGENT_VERSION)" \
		-o bin/$(AGENT_BIN) ./cmd/agent

# Cross-compile static Linux amd64 + arm64 binaries for distribution.
agent-cross:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \
		-ldflags="-s -w -X main.Version=$(AGENT_VERSION)" \
		-o bin/$(AGENT_BIN)-linux-amd64 ./cmd/agent
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build \
		-ldflags="-s -w -X main.Version=$(AGENT_VERSION)" \
		-o bin/$(AGENT_BIN)-linux-arm64 ./cmd/agent

# Build the kissops-agent Docker image for linux/amd64.
agent-docker-build:
	docker build --platform linux/amd64 \
		-f Dockerfile.agent \
		--build-arg AGENT_VERSION=$(AGENT_VERSION) \
		-t kissops-agent:$(IMAGE_TAG) .

run: build
	./$(BIN)

# test stays SQLite-only and needs no Docker. It is the one that runs on every
# change, so it has to stay fast and dependency-free.
test:
	go test -race -count=1 $(PKG)

PG_TEST_URL := postgres://postgres:test@localhost:55432/kissops_test?sslmode=disable

pg-up:
	docker compose -f docker-compose.test.yml up -d --wait

pg-down:
	docker compose -f docker-compose.test.yml down -v

# test-pg runs the tenant-boundary suite against a real Postgres: the
# consolidated baseline, the shared query code under the Postgres dialect, and
# the row-level-security isolation tests — including the BYPASSRLS negative
# control that proves the isolation tests are measuring the policies.
#
# internal/app is in scope alongside internal/storage because the boundary is
# not only a storage property: the cross-tenant probes drive the real router
# that NewHTTPServer builds, which is where a forgotten rescope actually lives.
#
# KISSOPS_RLS_STRICT makes an unscoped tenant-path statement an error rather
# than a silent empty result, so every test here doubles as a tenant-scope test.
# Production leaves it off on purpose — see StrictScope in rlsdriver.go.
#
# internal/support is here for one test: the support bundle's poison-pill
# proof (internal/support/collect/poison_test.go) seeds a real install with
# recognisable customer data and greps the collected bytes for it. It runs
# over apptest.Dialects(), but its Postgres half skips without
# KISSOPS_TEST_PG_URL — so leaving the package out of this target enforced
# "no customer data reaches a bundle" on exactly one of the two backends the
# product ships.
test-pg: pg-up
	KISSOPS_TEST_PG_URL='$(PG_TEST_URL)' KISSOPS_RLS_STRICT=1 \
		go test -count=1 ./internal/storage/... ./internal/app/... ./internal/apptest/... ./internal/e2e/... ./internal/support/...
	# Second pass: the same Postgres suite through the debug bar's recording driver (spec 2026-10-06 D10).
	# internal/apptest is here so KISSOPS_TEST_PG_INSTRUMENT's env default
	# (internal/apptest/postgres.go) is exercised, not just read.
	KISSOPS_TEST_PG_URL='$(PG_TEST_URL)' KISSOPS_RLS_STRICT=1 KISSOPS_TEST_PG_INSTRUMENT=1 \
		go test -count=1 ./internal/storage/postgres/... ./internal/app/... ./internal/apptest/...

capture-sdk: ## Regenerate internal/ingest/testdata/sdk from real Sentry SDKs (python3, node, go)
	bash internal/ingest/testdata/sdk/capture/run.sh

FUZZTIME ?= 10s
fuzz: ## Run every ingest fuzz target for $(FUZZTIME) each
	@for t in $$(go test ./internal/ingest -list 'Fuzz.*' | grep '^Fuzz'); do \
		echo "== $$t"; go test ./internal/ingest -run '^$$' -fuzz "^$$t\$$" -fuzztime $(FUZZTIME) || exit 1; \
	done

test-all: test test-pg

lint:
	golangci-lint run

test-golden-update: ## Rewrite notifier payload goldens after an intended change
	go test ./internal/alerting/notifiers -run Golden -update
	go test ./internal/grouping -run TestHashStability -update
	go test ./internal/ingest -run TestCorpusEnvelopesParse -update-corpus

fmt:
	gofmt -w .
	goimports -w .

tidy:
	go mod tidy

docker-build: ## Build the kissops server image (kissops:<commit>)
	docker build --platform linux/amd64 \
		--build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg BUILDTIME=$(BUILDTIME) \
		-t $(LOCAL_IMAGE) .

tailwind:
	@if [ -x ./bin/tailwindcss ]; then \
		./bin/tailwindcss -i internal/web/static/tailwind.src.css -o internal/web/static/tailwind.css --minify; \
	elif command -v tailwindcss >/dev/null 2>&1; then \
		tailwindcss -i internal/web/static/tailwind.src.css -o internal/web/static/tailwind.css --minify; \
	else \
		npx --yes -p tailwindcss@3 tailwindcss -i internal/web/static/tailwind.src.css -o internal/web/static/tailwind.css --minify; \
	fi

e2e: ## Browser smoke: builds the server, runs 3 Playwright tests (needs node>=20)
	cd e2e && ([ -d node_modules ] || npm ci) && npx playwright install chromium && npx playwright test

# ---------------------------------------------------------------------------
# Audit — see docs/audit.md.
#
# `make audit` needs only Go and git; `make audit-full` adds the checks that
# need Docker. Tools run as `go run module@version`, pinned here, so nothing is
# installed and go.mod gains nothing. The report lands in build/audit/.
# ---------------------------------------------------------------------------
.PHONY: audit audit-full audit-vuln audit-sec audit-deps audit-licenses audit-secrets audit-sbom audit-test audit-fuzz audit-arch audit-pg audit-image

GOVULNCHECK   := go run golang.org/x/vuln/cmd/govulncheck@v1.11.0
GOLANGCI_LINT := go run github.com/golangci/golangci-lint/cmd/golangci-lint@v1.64.8
GO_LICENSES   := go run github.com/google/go-licenses/v2@v2.0.1
GITLEAKS      := go run github.com/zricethezav/gitleaks/v8@v8.30.1
CYCLONEDX     := go run github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.9.0
# Pinned by digest, not tag: a scanner image is exactly what an attacker wants
# to swap, and a tag can be moved.
TRIVY_IMAGE   := aquasec/trivy:0.74.0@sha256:62b1e65e8869bc4b4c6aa4fa2b21595256c7c2f6018a9d9ad61caf87187c1969

AUDIT_DIR     := build/audit
AUDIT_CHECKS  := audit-vuln audit-sec audit-deps audit-licenses audit-secrets audit-sbom audit-arch audit-test audit-fuzz
AUDIT_LICENSES := MIT,BSD-2-Clause,BSD-3-Clause,Apache-2.0,ISC,MPL-2.0
SBOM_MAINS    := cmd/kissops cmd/agent cmd/kissops-cli

audit: ## Full code audit with Go + git only; writes build/audit/report.md
	@scripts/audit-report.sh $(AUDIT_CHECKS)

audit-full: ## audit + the Docker-only checks (Postgres suite, image scan)
	@scripts/audit-report.sh $(AUDIT_CHECKS) audit-pg audit-image

audit-vuln: ## Reachable vulnerabilities in dependencies and the Go toolchain
	go version
	$(GOVULNCHECK) ./...

audit-sec: ## Security lint (gosec & co.) on non-test code; accepted findings are //nolint'd with a reason
	$(GOLANGCI_LINT) run -c .golangci-audit.yml ./...

audit-deps: ## Module checksums, go.mod tidiness, no replace directives
	go mod verify
	go mod tidy -diff
	@if grep -qE '^[[:space:]]*replace[[:space:](]' go.mod; then echo "go.mod has replace directives"; exit 1; fi
	@echo "modules in build list: $$(go list -m all | wc -l | tr -d ' ')"

audit-licenses: ## Every dependency licence is on the allowlist
	$(GO_LICENSES) report ./... --ignore github.com/zone33hq/kissops 2>/dev/null
	$(GO_LICENSES) check ./... --ignore github.com/zone33hq/kissops --allowed_licenses=$(AUDIT_LICENSES)

audit-secrets: ## Secrets in the full git history; fixture allowlist in .gitleaks.toml
	$(GITLEAKS) detect --no-banner --redact --source . --config .gitleaks.toml

# Built from the binaries rather than the module (`bin`, not `app`): it lists
# exactly what is linked in, and needs no git metadata, so it works from a
# source tarball or a git worktree. Licences are audit-licenses' job.
audit-sbom: ## CycloneDX SBOM per shipped binary into build/audit/
	@mkdir -p $(AUDIT_DIR)/bin
	@for m in $(SBOM_MAINS); do \
		name=$$(basename $$m); \
		go build -ldflags "$(GO_LDFLAGS)" -o $(AUDIT_DIR)/bin/$$name ./$$m || exit 1; \
		$(CYCLONEDX) bin -json -version $(VERSION) -output $(AUDIT_DIR)/sbom-$$name.cdx.json $(AUDIT_DIR)/bin/$$name || exit 1; \
		echo "wrote $(AUDIT_DIR)/sbom-$$name.cdx.json"; \
	done

audit-arch: ## KissOPS invariants: anonymous surface, egress inventory, roles, project scope, netguard
	go test -count=1 -v -run 'TestAuditEgressInventory' ./internal/audit/
	go test -count=1 -v -run 'TestAuditAnonymousRequestsAreRefused' ./internal/app/
	go test -count=1 -run 'TestEveryMutatingRouteHasARole|TestResponderIsRefusedManagerOnlyRoutes|TestOwnerIsNotRefusedManagerOnlyRoutes|TestEveryGETRouteIsClassifiedForScope|TestScopedMemberSeesNoOtherProject|TestUnscopedAdminStillSeesEverything' ./internal/app/
	go test -count=1 ./internal/netguard/

audit-test: test ## The whole test suite with -race

audit-fuzz: ## Every ingest fuzz target, 10s each
	$(MAKE) fuzz FUZZTIME=10s

audit-pg: test-pg ## Postgres suite: forced RLS on every org table, cross-tenant reads, migration parity

audit-image: docker-build ## Scan the server image with trivy and refuse a root user
	@user=$$(docker image inspect -f '{{.Config.User}}' $(LOCAL_IMAGE)); \
	case "$$user" in ""|root|0|0:0) echo "image $(LOCAL_IMAGE) runs as root ($$user)"; exit 1;; esac; \
	echo "image user: $$user"
	docker run --rm -v /var/run/docker.sock:/var/run/docker.sock $(TRIVY_IMAGE) \
		image --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 $(LOCAL_IMAGE)
