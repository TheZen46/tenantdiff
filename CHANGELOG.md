# Changelog

All notable changes to `tenantdiff` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-03

**Second stable release (`v0.2.0`).** Adds HAR 1.2 trace ingestion (`tenantdiff import-har`), Single-Flight mid-run session refresh + per-actor `cookie_jar`/CSRF mode, `TD006` FK/ownership reassignment detection (validated on real unmodified `Directus 10.13.0 CVE-2024-6534` vs `10.13.2` patched at `0%` FPR), Sub-Action Parent Match (`POST`), bounded `202` async polling (`--async-wait`), `--sarif-min-severity`, `tenantdiff baseline init|verify|prune`, Composite GitHub Action (`action.yml`), and native Go fuzz + 120-route stress coverage.

### Validated Benchmarks & Fuzz Evidence (`v0.2.0`)
- **Real Historical CVE Validation (`Directus CVE-2024-6534` / `GHSA-3fff-gqw3-vj86`):** Verified verbatim in [`TheZen46/tenantdiff-benchmarks` Run 47071406013](https://github.com/TheZen46/tenantdiff-benchmarks/actions/runs/47071406013) (`directus/directus:10.13.0` vulnerable -> `exit 1`, `CONFIRMED=1 TD006` `C4_CAUSAL_FK_INJECTION` on `PATCH /presets/{id}`, `155 ms` + matching SARIF `error`; `directus/directus:10.13.2` patched -> `exit 0`, `CONFIRMED=0`, `0%` FPR, `0.00%` `unverified_ratio`, `153 ms`).
- **Scale & Fuzz Hardening:** `120`-route stress test (`974.8 ms`, `389` requests, `CONFIRMED=3`, `0%` healthy FPR, `1.85%` `unverified_ratio`, zero goroutine leaks); native Go fuzz tests `10s` per target (`FuzzParseHAR` `1,918,582`, `FuzzParseReader` `1,772,510`, `FuzzFlattenJSON` `514,420`, `FuzzNormalizeTemplate` `1,987,438`, `FuzzEvaluateProbe` `354,612` execs, zero failures).

### Added
- **Composite GitHub Action, Native Fuzz Suite & 120-Route Scale Benchmark (`action.yml`, `internal/*/fuzz_test.go`, `internal/executor/scale_test.go`):**
  - Added root [`action.yml`](action.yml) composite GitHub Action with SHA-256 checksum verification (`checksums.txt`) or `version: "source"` builds, SARIF `--sarif-min-severity` integration, and structured outputs (`exit-code`, `sarif-path`, `confirmed-count`), documented in [`docs/guides/github-actions-ci.md`](docs/guides/github-actions-ci.md).
  - Added native Go fuzz tests `FuzzParseReader`, `FuzzFlattenJSON`, `FuzzNormalizeTemplate`, and `FuzzEvaluateProbe` (enforcing zero raw canary leaks).
  - Added 120-route concurrent stress benchmark (`TestScale_120Routes_ZeroFPR_And_ThreeRealVulns`) with deterministic `5-25ms` server jitter covering `TD001`, Hybrid-Swap, and `TD006` at `0%` FPR, and fixed `executor.Run` idle transport connection cleanup (`client.CloseIdleConnections()`).
- **Documentation:** Updated [`README.md`](README.md) with the `v0.1.0` vs `v0.2.0` comparison matrix, complete CLI/guide navigation index, and updated [`docs/design/04-benchmark-plan.md`](docs/design/04-benchmark-plan.md).
- **Write-Side `TD006` FK-Injection, Sub-Actions & Async `202` Polling (`internal/config`, `internal/auth`, `internal/align`, `internal/oracle`, `internal/executor`):**
  - Added `TD006` (`BOLA_FK_INJECTION`, `CWE-639`, `C4_CAUSAL_FK_INJECTION`) to detect ownership/foreign-key reassignment on `PUT`/`PATCH`/sub-action mutations against `R_B`, with automatic identity ID extraction from `verify_url` and custom field opt-in via `mutations.fk_fields`.
  - Added Sub-Action Parent Match (`POST`/`PUT`/`PATCH`/`DELETE` `/<id>/<action>` paired with `GET /<id>`) with volatile-field double-read subtraction while preserving collection `POST` exclusion.
  - Added bounded exponential-backoff polling for `202 Accepted` mutations via `--async-wait` (default `2s`, max `3` polls, `async-202-unconfirmed` when unconfirmed).
- **SARIF Severity Filtering & Baseline Lifecycle CLI (`internal/config`, `internal/report`, `cmd/tenantdiff`):**
  - Added `--sarif-min-severity` (CLI default `confirmed`, optional `suspected`) to exclude non-deterministic `SUSPECTED` warnings from SARIF 2.1.0 Code Scanning uploads, plus `TD006` in driver rules and PoC rendering.
  - Added `tenantdiff baseline init`, `tenantdiff baseline verify` (exit `1` on stale suppressions), and `tenantdiff baseline prune` (`0600` atomic validated writes).
- **Documentation:** Updated [`docs/adr/ADR-003-detection-oracle-and-mutations.md`](docs/adr/ADR-003-detection-oracle-and-mutations.md), [`docs/design/01-system-dataflow.md`](docs/design/01-system-dataflow.md), [`docs/design/02-contracts-and-schemas.md`](docs/design/02-contracts-and-schemas.md), [`docs/design/03-detection-oracle.md`](docs/design/03-detection-oracle.md), and added [`docs/guides/mutations-and-baseline.md`](docs/guides/mutations-and-baseline.md).
- **Stateful Sessions & Single-Flight Refresh (`internal/config`, `internal/auth`, `internal/executor`):** Added `auth.refresh` with Single-Flight Mutex + Epoch Versioning (guaranteed 1 hook execution per expired epoch across N concurrent workers), `auth.session_mode: cookie_jar` (strictly per-actor RAM cookie isolation with `http.Client.Jar == nil`), `auth.csrf` (`cookie_name`, `header_name`, `bootstrap_url`), and [`docs/guides/auth-and-sessions.md`](docs/guides/auth-and-sessions.md).
- **HAR 1.2 Ingestion (`internal/har`, `cmd/tenantdiff`):** Added `tenantdiff import-har` (`--in`, `--out`, `--actor`, `--target-host`/`--include-host`, `--actor-header`, `--actor-host-map`, `--include-non2xx`, `--summary-json`) with selective text/JSON base64 decoding, browser asset/CORS/third-party host filtering, preventive in-RAM redaction guaranteeing 0 Secret-Tripwire hits, `FuzzParseHAR`, and [`docs/guides/har-workflow.md`](docs/guides/har-workflow.md).
- **Architecture & Planning:** Added [`docs/adr/ADR-006-v02-engine-expansion.md`](docs/adr/ADR-006-v02-engine-expansion.md) and [`docs/design/06-v02-architecture.md`](docs/design/06-v02-architecture.md) defining the `v0.2.0` architecture (`<= 12,500` non-test Go lines, `1` direct dependency invariant, isolated `internal/har` DAG leaf, stateful auth sessions, `TD006` FK-injection, sub-action pairing, bounded `202` polling, SARIF severity filtering, and baseline lifecycle CLI).
- **CI:** Enabled CI workflow execution on `dev/v0.2` pushes and PRs in `.github/workflows/ci.yml`.

## [0.1.0] - 2026-12-02

**First stable release (`v0.1.0`).** Includes the full Read-Only BOLA/IDOR/partial-leak/BFLA differential oracle, passive localhost recorder, `--allow-mutations` (`experimental`) causal write verification, Terminal / JSON `1.0` / SARIF `2.1.0` renderers, and `SKIPPED_EMPTY` handling validated against `Grafana 8.3.4`/`8.3.5`, `Directus 10.13.1`, and `Gitea 1.25.4` (`0%` `CONFIRMED` FPR and `0.00%` `unverified_ratio`).

### Fixed
- **`internal/oracle` & `internal/report` (`TD005` `BOLA_MUTATION` alignment):** Mapped cross-tenant `C4_CAUSAL_WRITE` findings to canonical `TD005` (`BOLA_MUTATION`, `CWE-639`) in accordance with `docs/design/02-contracts-and-schemas.md` §6.2, preserving `TD004` (`BFLA_ACTION`, `CWE-863`) for same-tenant cross-role / `admin_only` actions and `TD003` (`BOLA_UNAUTH`, `CWE-862`) for anonymous writes, and registered `TD001`–`TD005` in SARIF 2.1.0 driver rules.

## [0.1.0-rc.2] - 2026-12-02

**Status:** Release candidate published (`v0.1.0-rc.2`, commit `780d4e8`). All 3 Tier-1 + Gitea benchmark jobs passed 100% green in [`TheZen46/tenantdiff-benchmarks` Run 46971078077](https://github.com/TheZen46/tenantdiff-benchmarks/actions/runs/46971078077) with **`0%` FPR (`CONFIRMED=0`, `SUSPECTED=0`, `INCONCLUSIVE=0`, `unverified_ratio=0.00%`)** across `Grafana 8.3.5` (`22` routes), `Directus 10.13.1` (`22` routes), and `Gitea 1.25.4` (`17` routes), plus `100%` detection on `CVE-2022-21713` and all controlled read/write/BFLA regressions.

### Fixed
- **`internal/oracle` & `internal/report`:** Separated valid `2xx` structurally empty JSON responses (`[]`, `{}`, `{"data":[]}`) from real teardown/error failures (`404`/`410`/`5xx`/HTML wall/empty body) by introducing canonical `SKIPPED_EMPTY` (`a1-empty-json`). `SKIPPED_EMPTY` is reported explicitly in Terminal/JSON coverage balance without inflating `unverified_ratio`, while preserving `E_eval == 0 -> exit 2`.

## [0.1.0-rc.1] - 2026-12-02

**Status:** Feature-frozen `v0.1` pre-release published (`b530b29`). Real-app Tier-1 & Cold Holdout Blind benchmark results recorded against `v0.1.0-rc.1` in `TheZen46/tenantdiff-benchmarks` ([Run 46966715160](https://github.com/TheZen46/tenantdiff-benchmarks/actions/runs/46966715160)): `0%` `CONFIRMED` FPR across Grafana `8.3.5`, Directus `10.13.1`, and Gitea `1.25.4`; `CVE-2022-21713` (`TD001`, `80 ms`) + Directus controlled Read-Only (`TD001`, `40 ms`) and GET-paired `PATCH` (`TD004`, `60 ms`) confirmed; Gitea cold run also hit `1` `INCONCLUSIVE` (`a1-dead-or-empty` on empty `[]` `/hooks`, `33.33%` -> `exit 2`).

### Validated Benchmarks & Fuzz Evidence (`v0.2.0` / `dev/v0.2`)
- **Real Historical CVE Validation (`Directus CVE-2024-6534` / `GHSA-3fff-gqw3-vj86`):** Verified verbatim in [`TheZen46/tenantdiff-benchmarks` Run 47071406013](https://github.com/TheZen46/tenantdiff-benchmarks/actions/runs/47071406013) (`directus/directus:10.13.0` vulnerable -> `exit 1`, `CONFIRMED=1 TD006` `C4_CAUSAL_FK_INJECTION` on `PATCH /presets/{id}`, `155 ms` + matching SARIF `error`; `directus/directus:10.13.2` patched -> `exit 0`, `CONFIRMED=0`, `0%` FPR, `0.00%` `unverified_ratio`, `153 ms`).
- **Scale & Fuzz Hardening:** `120`-route stress test (`974.8 ms`, `389` requests, `CONFIRMED=3`, `0%` healthy FPR, `1.85%` `unverified_ratio`, zero goroutine leaks); native Go fuzz tests `10s` per target (`FuzzParseHAR` `1,918,582`, `FuzzParseReader` `1,772,510`, `FuzzFlattenJSON` `514,420`, `FuzzNormalizeTemplate` `1,987,438`, `FuzzEvaluateProbe` `354,612` execs, zero failures).

### Added
- **`internal/config`:** Strict `tenantdiff.yaml` (`schema_version: 1`) loader with unknown-field checks, v0.2 field rejections, named `tenant_context` slots, Secret-Tripwire on actor context headers, `tdv1:` field-sensitive baseline (`tenantdiff.baseline.json`), and runtime fail-fast guards.
- **`internal/trace`:** Bounded NDJSON `trace.jsonl` (`schema_v: 1`) parser preserving raw `EscapedPath` and query parameter order, `UseNumber()` 64-bit JSON flattening, and strict CI Secret-Tripwire.
- **`internal/recorder`:** Passive localhost HTTP/1.1 reverse proxy (`tenantdiff record`) with RAM-only auth/cookie/secret-key stripping, `br`/`zstd` encoding stripping, static/auth noise filtering, and `0600` atomic writes.
- **`internal/align`:** Deterministic 4-stage route canonicalization (`exact_literal` -> `route_hint` -> `tenant_context` slots -> regex ID), `O(1)`/`O(L)` Hybrid-Swap vector generation, and anti-filter-API `GET`-to-mutation pairing.
- **`internal/auth`:** RAM-only static `auth.env` and shell-free one-shot `auth.acquire` execution, pre-flight identity/liveness checks, `http.Client.Jar = nil`, and mid-run Auth Circuit Breaker (`AUTH_BROKEN`, `exit 2`).
- **`internal/oracle`:** Deterministic Stage 0/1/2 Read-Only oracle (`C1_CANARY`, `C2_TWIN_EXCLUSIVE` with anti-prose guard, `C3_ADMIN_ONLY`), 3-branch Canary Audit, `1 > 2 > 0` exit precedence, closed 100% `CoverageBalance`, and experimental causal write/delete evaluation (`C4_CAUSAL_WRITE`, `BuildMutationPayload`, `DetectSoftDeleteTransition`).
- **`internal/executor`:** Concurrent Read-Only worker pool, lazy escalation (`A2`, `B_own`, `P_Neg`), automatic small-API circuit breaker threshold, and `--allow-mutations` (`experimental`) serial `PUT`/`PATCH`, Self-Mutation Control Probe on `R_B`, `ETag`/`If-Match`, and leaf-to-root `DELETE` phases.
- **`internal/report`:** `<10s` executive Terminal renderer, deterministic JSON `1.0` renderer, secret-free sanitized `curl` PoC builder, and SARIF `2.1.0` renderer (`TD001`–`TD004`, independent `partialFingerprints["tenantdiff/v1"]`, zero raw secrets/canaries).
- **`cmd/tenantdiff`:** Single-binary stdlib CLI exposing `record`, `check` (`--profile`, `--format terminal|json|sarif`, `--allow-mutations`, `--strict`, `--out`, `--max-inconclusive`), and `version`.
- **CI, Release & Governance:** Hardened `.github/workflows/ci.yml` (pinned Action SHAs, `go build`, `go vet`, `-race`, `go-licenses`, `govulncheck`, DCO PR gate), `.github/workflows/release.yml` (static 6-target cross-builds + SHA-256 `checksums.txt`), `README.md`, and `THIRD_PARTY_NOTICES.md`.

### Security
- Zero raw credentials, cookies, response bodies, or literal canary strings are emitted in terminal, JSON, SARIF, or PoC outputs.
- `--allow-mutations` refuses execution (`exit 2`) if `Trace_B` is absent or if the target is non-loopback without `target.ephemeral: true`.
