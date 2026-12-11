# Auditing KissOPS

One command audits the codebase. It needs Go and git, nothing else. It is
meant for anyone deciding whether to run KissOPS: a security reviewer, a
buyer's auditor, or you before an upgrade. Run it on a checkout of the
version you intend to deploy.

```sh
make audit        # Go + git only
make audit-full   # + Postgres suite and container image scan (needs Docker)
```

Each check runs even if an earlier one fails. The result is
`build/audit/report.md`, one line per check, with each check's full output in
`build/audit/<check>.log` next to it. The command exits non-zero when any check
fails, so CI can gate on it.

Every check is also its own make target (`make audit-vuln`, `make audit-arch`,
…). The Makefile holds the exact commands: nothing is hidden in a script.
Third-party tools run as `go run module@version` at a pinned version, so
nothing gets installed and `go.mod` does not change.

## What each check does

| Check | Tool | Fails when |
|---|---|---|
| `audit-vuln` | govulncheck | a known vulnerability in a dependency or the Go toolchain is reachable from our code |
| `audit-sec` | golangci-lint: gosec, bodyclose, sqlclosecheck, rowserrcheck, noctx (`.golangci-audit.yml`) | a finding in non-test code. Accepted findings carry `//nolint:<linter> // <reason>` at the line, so every exception can be reviewed where it lives |
| `audit-deps` | `go mod verify`, `go mod tidy -diff` | a module checksum mismatch, an untidy go.mod, or a `replace` directive |
| `audit-licenses` | go-licenses | a dependency licence outside MIT, BSD-2/3, Apache-2.0, ISC or MPL-2.0 |
| `audit-secrets` | gitleaks, full git history | a hit that is not allowlisted in `.gitleaks.toml` (test fixtures only; each entry carries its reason) |
| `audit-sbom` | cyclonedx-gomod | never, unless generation breaks. Writes one CycloneDX SBOM per shipped binary |
| `audit-arch` | Go tests | a KissOPS invariant is broken (next section) |
| `audit-test` | `go test -race ./...` | any test fails |
| `audit-fuzz` | Go fuzzing, 10 s per ingest parser | a crasher |
| `audit-pg` | Postgres suite (Docker) | forced row-level security missing on a table with `org_id`, a cross-tenant read returns rows, or SQLite and Postgres migrations diverge |
| `audit-image` | trivy (image pinned by digest) | a fixable HIGH/CRITICAL vulnerability in the server image, or the image runs as root |

## KissOPS invariants (`audit-arch`)

These are ordinary tests: they also run on every `go test ./...`. Each one
fails naming the route or the call site, and says what to write down to fix it.

| Invariant | Test |
|---|---|
| Every route either needs a session or is on a written list of routes that don't, each with its reason. Proven by sending every route a request with no credentials | `TestAuditAnonymousRequestsAreRefused` |
| Every place the code can open an outbound connection is listed, with who controls the destination. A destination an org member controls must go through `netguard` (SSRF). `-v` prints the list, which is the egress inventory an air-gapped install needs | `TestAuditEgressInventory` |
| Every state-changing route declares the minimum role it needs | `TestEveryMutatingRouteHasARole` |
| A responder is refused admin-only routes; an owner is not | `TestResponderIsRefusedManagerOnlyRoutes`, `TestOwnerIsNotRefusedManagerOnlyRoutes` |
| Every page is classified for project-scoped members, who never see another project's data | `TestEveryGETRouteIsClassifiedForScope`, `TestScopedMemberSeesNoOtherProject` |
| The outbound policy refuses cloud metadata, link-local and, unless allowed, private addresses, including after DNS and redirects | `internal/netguard` |

## What the audit does not cover

- **How an install is configured.** It does not check TLS, default passwords,
  API key age or backup freshness on a running instance, and no such
  configuration audit exists yet. The support bundle's diagnosis
  (`kissops support-bundle --check`, see
  [operations.md](./operations.md#something-is-wrong-with-my-install)) checks
  an install's health (migrations, workers, connection pool, clock), not its
  security settings.
- **Dynamic testing.** No DAST, no penetration test. Fuzzing covers only the
  ingest parsers.
- **SQL injection** beyond gosec's SQL string-formatting rules. The dialect
  helpers join constant identifiers into queries by design; values always go
  through placeholders.
- **Whether netguard is really wired at each egress site.** The inventory lists
  the call sites; each site's own tests check the wiring. The scan does not
  prove it.
- **Vulnerabilities fixed after your Go version.** `audit-vuln` scans with the
  toolchain `go.mod` selects (the `toolchain` line). The report prints
  `go version`.
- **Compliance mapping.** No score, no SOC 2 / ISO 27001 mapping.

Security issues: see [SECURITY.md](../SECURITY.md).
