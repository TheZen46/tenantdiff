# tenantdiff

`tenantdiff` is a single-binary, stateless Go CLI for CI/CD that deterministically detects multi-tenant API authorization isolation regressions (**BOLA/IDOR**, partial field leakage, unauthenticated access, **BFLA**, and opt-in write BOLA + `TD006` FK/ownership reassignment) against live HTTP JSON APIs.

---

## Positioning: What It Solves and When Not to Use It

### What `tenantdiff` solves
- **Authorization coverage drift in CI:** automatically replays functional API traces recorded via `tenantdiff record`, imported from browser/Playwright/mitmproxy archives via `tenantdiff import-har`, or emitted from in-process test suites across peer tenants, lower-privileged roles, and unauthenticated requests.
- **Partial field leakage & silent regressions:** detects responses that return `200 OK` while leaking another tenant's records, nested fields, or metadata (`TD001`–`TD003`), cross-role BFLA exposure (`TD004`), broken ownership enforcement on paired `PUT`/`PATCH`/`DELETE`/sub-action writes (`TD005`), and ownership/foreign-key reassignment on `R_B` (`TD006`).
- **Deterministic verdicts without opaque heuristics:** uses explicit canaries (`C1`), Twin-Trace cross-tenant exclusivity (`C2`), declared admin routes (`C3`), and causal read-back (`C4` opt-in), with a 100% closed coverage balance.

### When NOT to use `tenantdiff`
- **Not a replacement for unit/policy tests** on authorization middleware or RBAC rules.
- **Not a replacement for database-level tenant isolation** (Row-Level Security, tenant-scoped SQL/ORM filters).
- **Not a general-purpose DAST/fuzzer** and **not** a GraphQL, gRPC, WebSocket, or HTML-form CSRF scanner (`application/json` / `*+json` HTTP/1.1 REST APIs only).
- **Requires a live ephemeral target and real credentials:** `tenantdiff` replays HTTP requests directly; transactional per-test rollbacks (`BEGIN ... ROLLBACK`) or mocked auth bypasses break replay.

---

## Quickstart (< 5 Minutes)

### 1. Install or build from source

Download a pre-built static archive (`linux`/`darwin`/`windows`, `amd64`/`arm64` + `checksums.txt`) from [GitHub Releases (`v0.1.0`)](https://github.com/TheZen46/tenantdiff/releases/tag/v0.1.0), install with Go `1.27+`, or build from source:

```bash
go install github.com/TheZen46/tenantdiff/cmd/tenantdiff@v0.1.0

# Or build locally from a cloned checkout:
CGO_ENABLED=0 go build -o tenantdiff ./cmd/tenantdiff
```

### 2. Write a minimal `tenantdiff.yaml` (< 40 lines)

```yaml
schema_version: 1
target:
  base_url: "http://127.0.0.1:8080"
actors:
  tenant_a:
    tenant: "acme"
    role: "admin"
    verify_url: "/api/me"
    auth:
      env:
        Authorization:
          var: "TENANT_A_TOKEN"
          prefix: "Bearer "
  tenant_b:
    tenant: "globex"
    role: "member"
    verify_url: "/api/me"
    auth:
      env:
        Authorization:
          var: "TENANT_B_TOKEN"
          prefix: "Bearer "
canaries:
  tenant_a:
    - name: acme_secret_note
      value: "canary-acme-9911"
policy:
  baseline: "tenantdiff.baseline.json"
  max_inconclusive_ratio: 0.20
```

### 3. Record or import functional traffic (`record` / `import-har`)

Start the passive localhost HTTP/1.1 proxy in front of your running app and run your existing E2E tests through `127.0.0.1:8081`, **or** convert an existing browser/Playwright HAR 1.2 recording (secret headers and binary assets are stripped in RAM before writing disk lines with `0600` permissions):

```bash
# Option A: live reverse proxy (supports --upstream, --listen, --out, --actor, --unsafe-bind, --rewrite-host, --upstream-insecure-tls, --append)
tenantdiff record \
  --upstream http://127.0.0.1:8080 \
  --listen 127.0.0.1:8081 \
  --out trace_a.jsonl \
  --actor tenant_a

# Option B: import HAR 1.2 archive (supports --target-host, --include-host, --actor-header, --actor-host-map, --include-non2xx, --summary-json)
tenantdiff import-har \
  --in session_a.har \
  --out trace_a.jsonl \
  --actor tenant_a \
  --target-host api.example.test
```

### 4. Run checks and manage baselines (`check` / `baseline`)

```bash
export TENANT_A_TOKEN="eyJ..."
export TENANT_B_TOKEN="eyJ..."

# Read-only PR gate (terminal or JSON report)
tenantdiff check \
  --config tenantdiff.yaml \
  --trace-a trace_a.jsonl \
  --trace-b trace_b.jsonl \
  --profile pr-gate \
  --format terminal

# SARIF 2.1.0 for GitHub Code Scanning (defaults to --sarif-min-severity confirmed)
tenantdiff check \
  --config tenantdiff.yaml \
  --trace-a trace_a.jsonl \
  --trace-b trace_b.jsonl \
  --format sarif \
  --sarif-min-severity confirmed \
  --out tenantdiff.sarif

# Experimental mutations (PUT/PATCH/DELETE, POST sub-actions, TD006 FK-injection, 202 polling)
tenantdiff check \
  --config tenantdiff.yaml \
  --trace-a trace_a.jsonl \
  --trace-b trace_b.jsonl \
  --profile nightly-deep \
  --allow-mutations \
  --async-wait 2s

# Manage field-sensitive baselines (init / verify / prune)
tenantdiff baseline init --from report.json --out tenantdiff.baseline.json --reason "accepted-shared-endpoint"
tenantdiff baseline verify --baseline tenantdiff.baseline.json --from new_report.json
tenantdiff baseline prune --baseline tenantdiff.baseline.json --from new_report.json --out tenantdiff.baseline.json
```

Other `check` flags: `--baseline`, `--max-inconclusive`, `--allow-unverified-auth`, `--base-url`, `--workers`, `--budget`, `--strict`, `--insecure-tls`. For `baseline init`, add `--include-suspected` to suppress `SUSPECTED` entries as well. Run `tenantdiff version` for build metadata.

---

## `trace.jsonl` v1.0 Contract & In-Process Preconditions

`trace.jsonl` is UTF-8 NDJSON (`schema_v: 1`, max `600 KiB` per line, max `256 KiB` per body). You can emit it via `tenantdiff record` or directly from *in-process* tests (`httptest`, `TestClient`, `supertest`, `MockMvc`).

Minimal example (4 exchanges):

```json
{"actor":"tenant_a","method":"GET","url":"/api/invoices/101","status":200,"res_body":{"id":101,"note":"canary-acme-9911"},"route_hint":"/api/invoices/{id}","test_name":"TestGetInvoice","schema_v":1}
{"actor":"tenant_a","method":"PATCH","url":"/api/invoices/101","status":200,"req_body":{"note":"updated"},"res_body":{"id":101,"note":"updated"},"route_hint":"/api/invoices/{id}","schema_v":1}
{"actor":"tenant_b","method":"GET","url":"/api/invoices/202","status":200,"res_body":{"id":202,"note":"globex-note"},"route_hint":"/api/invoices/{id}","schema_v":1}
{"actor":"tenant_b","method":"PATCH","url":"/api/invoices/202","status":200,"req_body":{"note":"globex-upd"},"res_body":{"id":202,"note":"globex-upd"},"route_hint":"/api/invoices/{id}","schema_v":1}
```

### 4 Non-Negotiable Preconditions for *In-Process* Emitters

1. **Committed persistent database:** no per-test `BEGIN ... ROLLBACK` wrappers and no ephemeral SQLite `:memory:` DB; seeded fixtures must remain live throughout `tenantdiff check`.
2. **Live HTTP listener at replay:** `target.base_url` must serve HTTP requests during the full execution of `tenantdiff check`.
3. **Genuine HTTP credentials:** no test-only auth bypass (`force_authenticate` / `dependency_overrides`); probes execute real authentication and authorization paths.
4. **Real AuthZ path & atomic trace writes:** write one trace file per parallel worker and concatenate without broken lines, never logging `Authorization`, `Cookie`, API keys, or query credentials.

---

## Exit Codes, Statuses, and Coverage Balance

Exit code precedence is strictly deterministic: **`exit 1 > exit 2 > exit 0`**.

| Exit Code | Meaning | Blocking Trigger |
| :---: | :--- | :--- |
| **`0`** | Pass | `CONFIRMED == 0`, zero integrity errors, `CanaryAudit` passed, `unverified_ratio <= 0.20`, `Evaluated > 0`. |
| **`1`** | Vulnerability Found | `CONFIRMED >= 1` (`TD001`–`TD005`), wins even if the run is `degraded: true`. |
| **`2`** | Integrity / Config / Auth Error | Schema invalid, `SECRET_IN_TRACE`, `AUTH_RESOLVE_FAILED`, `PREFLIGHT_FAILED`, `AUTH_BROKEN`, `CANARY_AUDIT_FAILED`, `INSUFFICIENT_ORACLE_INPUT`, `--allow-mutations` safety guard failure, `Evaluated == 0`, or `unverified_ratio > max_inconclusive_ratio`. |

### Closed 100% Coverage Equation

```text
TotalUniqueRoutes = Evaluated + Inconclusive + SkippedBudget + SkippedEmpty + SkippedUnpaired + SkippedPolicy
Evaluated         = Pass + Confirmed + Suspected + Baselined
unverified_ratio  = (Inconclusive + SkippedBudget) / (Evaluated + Inconclusive + SkippedBudget)
```

| Status | Rule / Meaning | In `unverified_ratio`? |
| :--- | :--- | :--- |
| **`CONFIRMED`** | Deterministic proof: `C1_CANARY` (declared canary hit), `C2_TWIN_EXCLUSIVE` (Twin-Trace exclusive non-prose transfer), `C3_ADMIN_ONLY` (declared `admin_only` BFLA), `C4_CAUSAL_WRITE` (verified read-back state change with `--allow-mutations`), or `C4_CAUSAL_FK_INJECTION` (`TD006` ownership/FK reassignment). Rules: `TD001` `BOLA_READ` (CWE-639), `TD002` `BOLA_PARTIAL_LEAK` (CWE-200), `TD003` `BOLA_UNAUTH` (CWE-862), `TD004` `BFLA_ACTION` (CWE-863), `TD005` `BOLA_MUTATION` (CWE-639), `TD006` `BOLA_FK_INJECTION` (CWE-639). | Denominator (`Evaluated`) |
| **`SUSPECTED`** | Non-confirmed overlap (e.g., `C2` high-entropy prose downgraded, `lane3-no-canary`, weak overlap, or `total_count` metadata leak). Non-blocking warning (`warning` in SARIF). | Denominator (`Evaluated`) |
| **`PASS`** | Live owner `2xx`, explicit `401`/`403`/`404`/`410`, redirect/HTML auth wall, soft error, `own-resource-collision`, or mutation silent-ignore / verified `R_B` control probe deny. | Denominator (`Evaluated`) |
| **`BASELINED`** | Matches an exact field-sensitive `tdv1:` entry in `tenantdiff.baseline.json`. | Denominator (`Evaluated`) |
| **`INCONCLUSIVE`** | `P_A1` dead (`404`/`410`/`5xx`/HTML wall/empty body), timeout/`429`/`5xx`, `A1 != A2` full volatility, `AUTH_BROKEN`, or `R_B` Self-Mutation Control Probe failure (`403`/`419`/`400`/`422`). | **Numerator + Denominator** |
| **`SKIPPED_BUDGET`** | Budget timer (`--budget`, default `90s` `pr-gate` / `900s` `nightly-deep`) expired before probing. | **Numerator + Denominator** |
| **`SKIPPED_EMPTY`** | Live `P_A1` `2xx` structurally empty JSON payload with zero data leaves (`[]`, `{}`, `{"data":[]}`). Does not inflate `unverified_ratio`, while `Evaluated == 0` still returns `exit 2`. | Excluded |
| **`SKIPPED_UNPAIRED`** | Mutations disabled in read-only mode, `POST`, `202 Accepted` async, missing paired `GET` (or failed anti-filter-API query check), or `UNVERIFIABLE_MUTATION` (masked/write-only fields). | Excluded |
| **`SKIPPED_POLICY`** | Declared `policy.shared_endpoints`, static/auth noise, truncated payload `> 256 KiB`, or non-JSON content. | Excluded |

---

## Security, Privacy, and CI Guarantees

- **Zero secrets in outputs:** static `auth.env` headers and one-shot shell-free `auth.acquire` credentials stay strictly in RAM (`http.Client.Jar = nil`, redirects disabled). Terminal, JSON (`--format json`), SARIF (`--format sarif`), and `curl` PoCs use symbolic env placeholders (`$VAR` / `$TENANTDIFF_PROBE_AUTH`) and never print raw tokens, cookies, or literal canary values.
- **Secret-Tripwire:** traces containing bearer/API-key/cookie headers, credential query parameters, JWTs, PEM blocks, or provider prefixes fail fast with `exit 2` (`SECRET_IN_TRACE`) under `--strict` or CI environments (`CI`, `GITHUB_ACTIONS`, `GITLAB_CI`, `CIRCLECI`, `BUILDKITE`, `TF_BUILD`).
- **Mutation safety guardrails (`--allow-mutations`, `experimental`):** read-only is always default. Enabling `--allow-mutations` requires `--trace-b` **and** either a loopback target (`localhost`/`127.0.0.1`/`::1`) or explicit `target.ephemeral: true`; otherwise `exit 2`. Read-only `GET` probes always run first, followed by serial `PUT`/`PATCH` (with `ETag`/`If-Match` and `R_B` control probe on `403`/`419`/`400`/`422`), then leaf-to-root `DELETE`.
- **SARIF `partialFingerprints`:** SARIF results anchor cleanly to `tenantdiff.yaml:1` (or `--config` path) while computing `partialFingerprints["tenantdiff/v1"]` strictly from `(method, route_template, rule_id:context_mode, source_actor->probe_actor)` so GitHub Code Scanning tracks distinct endpoints independently without collapsing alerts.

---

## Capabilities: `v0.1.0` vs `v0.2.0` (`dev/v0.2`)

| Capability | `v0.1.0` | `v0.2.0` (`dev/v0.2`) |
| :--- | :--- | :--- |
| **Trace Ingestion** | Passive localhost HTTP/1.1 proxy (`record`) + public `trace.jsonl` v1.0 schema | Added `tenantdiff import-har` (`HAR 1.2` converter with preventive RAM redaction & host/actor filtering) |
| **Authentication & Sessions** | Static `auth.env` + 1-shot pre-run `acquire` (`Client.Jar = nil`) + Auth Circuit Breaker | Added `auth.refresh` (Single-Flight Mutex + Epoch versioning), per-actor `session_mode: cookie_jar`, `auth.csrf` propagation, `IdentityIDs` extraction on `verify_url` |
| **Mutations & Oracle** | `PUT`/`PATCH`/`DELETE` exact-URL `GET`-paired (`--allow-mutations`), `TD001`–`TD005` | Added `TD006` FK/ownership reassignment (`C4_CAUSAL_FK_INJECTION`, `mutations.fk_fields`), Sub-Action Parent Match (`POST`), bounded `202` async polling (`--async-wait`) |
| **Outputs, CI & Baseline** | Terminal, JSON `1.0`, SARIF `2.1.0`, exact field-sensitive `tdv1:` baseline lookup | Added `--sarif-min-severity` (`confirmed`/`suspected`), `baseline init`/`verify`/`prune`, Composite GitHub Action ([`action.yml`](action.yml)) |
| **Protocols & Deferred Work** | HTTP/1.1 `application/json` & `*+json` | OpenAPI ingestion, GraphQL, gRPC, `R_A` restore, and `expires_at` remain deferred post-`v0.2` |

---

## Documentation & Operational Guides

- **Operational Guides:**
  - [HAR 1.2 Ingestion Workflow](docs/guides/har-workflow.md)
  - [Stateful Authentication, Refresh & CSRF Sessions](docs/guides/auth-and-sessions.md)
  - [Experimental Mutations (`TD006`) & Baseline Lifecycle](docs/guides/mutations-and-baseline.md)
  - [GitHub Actions CI & SARIF 2.1.0 Setup](docs/guides/github-actions-ci.md)
- **Architecture & Contracts:**
  - [Component Architecture & State Machine](docs/design/01-system-dataflow.md)
  - [Contracts & Schemas (`tenantdiff.yaml`, `trace.jsonl`, Baseline, SARIF)](docs/design/02-contracts-and-schemas.md)
  - [Differential Oracle & Mutation Spec](docs/design/03-detection-oracle.md)
  - [v0.2 Engine Architecture](docs/design/06-v02-architecture.md) and [ADR-006](docs/adr/ADR-006-v02-engine-expansion.md)
  - [Benchmark Plan & Methodology](docs/design/04-benchmark-plan.md)

---

## Benchmarks (Tier-1 Real-App Corpus on `v0.1.0`)

External reproducible black-box harnesses live in [`TheZen46/tenantdiff-benchmarks`](https://github.com/TheZen46/tenantdiff-benchmarks) (`ADR-005`) so AGPL/BSL containers remain isolated. All measurements below come verbatim from GitHub Actions (`ubuntu-latest`, 100% green across all 3 jobs) run [46974032687](https://github.com/TheZen46/tenantdiff-benchmarks/actions/runs/46974032687) against release tag [`v0.1.0`](https://github.com/TheZen46/tenantdiff/releases/tag/v0.1.0):

### Unmodified Historical CVE (`Grafana OSS`) & Clean Negatives (`Grafana`, `Directus`)

| Target | Class / Scenario | Routes | Observed Outcome | FPR (`CONFIRMED`) | `unverified_ratio` | CLI Latency |
| :--- | :--- | :---: | :--- | :---: | :---: | :---: |
| **Grafana OSS** (`8.3.4` vuln) | **Historical CVE:** `CVE-2022-21713` (`GET /api/teams/{id}`) | `22` | `exit 1` (`CONFIRMED=1` `TD001`, `PASS=16`, `SKIPPED_EMPTY=3`, `SKIPPED_POLICY=2`) | `0%` | `0.00%` | `232 ms` |
| **Grafana OSS** (`8.3.5` fixed) | Clean Negative (patched Teams + UUID folders/dashboards/lists/empty endpoints) | `22` | `exit 0` (`CONFIRMED=0`, `SUSPECTED=0`, `PASS=17`, `SKIPPED_EMPTY=3`, `SKIPPED_POLICY=2`) | `0%` | `0.00%` | `229 ms` |
| **Directus** (`10.13.1`, `sqlite3`) | Clean Negative (RBAC-scoped collections, queries, `/users/me`, `archived_notes`, `/presets`) | `22` | `exit 0` (`CONFIRMED=0`, `SUSPECTED=0`, `PASS=17`, `SKIPPED_EMPTY=2`, `SKIPPED_UNPAIRED=1`, `SKIPPED_POLICY=2`) | `0%` | `0.00%` | `306 ms` |
| **Directus** (`10.13.1`, `sqlite3`) | Controlled Read-Only RBAC/policy misconfiguration (`?fields=*` on `invoices`) | `22` | `exit 1` (`CONFIRMED=4` incl. `TD001`, `PASS=13`, `SKIPPED_EMPTY=2`, `SKIPPED_UNPAIRED=1`, `SKIPPED_POLICY=2`) | `0%` | `0.00%` | `274 ms` |
| **Directus** (`10.13.1`, `sqlite3`) | Controlled `--allow-mutations` RBAC/policy misconfiguration (`GET`-paired `PATCH` on `invoices`) | `22` | `exit 1` (`CONFIRMED=5` incl. `TD005` `C4_CAUSAL_WRITE`, `PASS=13`, `SKIPPED_EMPTY=2`, `SKIPPED_POLICY=2`) | `0%` | `0.00%` | `297 ms` |

### Gitea `1.25.4` (Holdout Initial Cold Run on `rc.1` -> Post-Fix Validation)

| Target | Class / Scenario | Routes | Observed Outcome | FPR (`CONFIRMED`) | `unverified_ratio` | CLI Latency |
| :--- | :--- | :---: | :--- | :---: | :---: | :---: |
| **Gitea** (`1.25.4`, post-fix) | Clean Negative (private orgs/repos/labels, user/orgs/emails, empty hooks/issues/milestones) | `17` | `exit 0` (`CONFIRMED=0`, `SUSPECTED=0`, `PASS=11`, `SKIPPED_EMPTY=3`, `SKIPPED_UNPAIRED=1`, `SKIPPED_POLICY=2`) | `0%` | `0.00%` | `230 ms` |
| **Gitea** (`1.25.4`, post-fix) | Controlled `P1` RBAC/policy misconfiguration (collaborator `read` grant -> Read IDOR) | `17` | `exit 1` (`CONFIRMED=6` incl. `TD001`, `PASS=5`, `SKIPPED_EMPTY=3`, `SKIPPED_UNPAIRED=1`, `SKIPPED_POLICY=2`) | `0%` | `0.00%` | `269 ms` |
| **Gitea** (`1.25.4`, post-fix) | Controlled `P2` RBAC/policy misconfiguration (`write` grant + `--allow-mutations` `PATCH` label) | `17` | `exit 1` (`CONFIRMED=7` incl. `TD005` `C4_CAUSAL_WRITE`, `PASS=5`, `SKIPPED_EMPTY=3`, `SKIPPED_POLICY=2`) | `0%` | `0.00%` | `318 ms` |
| **Gitea** (`1.25.4`, post-fix) | Controlled `P3` RBAC/policy misconfiguration (`Owners` team `admin_only` exposure -> BFLA) | `17` | `exit 1` (`CONFIRMED=8` incl. `TD004` `C3_ADMIN_ONLY`, `PASS=3`, `SKIPPED_EMPTY=3`, `SKIPPED_UNPAIRED=1`, `SKIPPED_POLICY=2`) | `0%` | `0.00%` | `275 ms` |

> **Methodology & Holdout Disclosure:** Only **Grafana `8.3.4` (`CVE-2022-21713`)** is an unmodified historical CVE. All **Directus `10.13.1`** and **Gitea `1.25.4`** positive scenarios (`P1`–`P3`) are **controlled RBAC/policy misconfigurations** applied via official application APIs on unmodified container images (never source-code patches). Under Phase D anti-leakage rules, `Gitea 1.25.4` was first executed cold (strict blind) on frozen [`v0.1.0-rc.1`](https://github.com/TheZen46/tenantdiff/releases/tag/v0.1.0-rc.1) (run [46966715160](https://github.com/TheZen46/tenantdiff-benchmarks/actions/runs/46966715160)), yielding **`0%` `CONFIRMED` FPR** and revealing `INCONCLUSIVE` on unseeded `200 []` `/hooks`. After implementing the generic [`SKIPPED_EMPTY`](docs/design/03-detection-oracle.md#32-tabella-di-verit%C3%A0-completa-degli-stati) classification (no Gitea-specific rules), Gitea `1.25.4` was validated against the expanded `17`-route suite and controlled RBAC/policy misconfigurations as a **post-fix (no longer blind)** validation.

### Verified `v0.2.0` (`dev/v0.2`) Validation Highlights

- **Historical CVE (`Directus CVE-2024-6534` / `GHSA-3fff-gqw3-vj86`, unmodified containers):** Verified verbatim in [`TheZen46/tenantdiff-benchmarks` Run 47071406013](https://github.com/TheZen46/tenantdiff-benchmarks/actions/runs/47071406013) using vanilla `app_access: true` roles:
  - **`directus/directus:10.13.0` (vulnerable):** `exit 1` (`CONFIRMED=1` **`TD006` `BOLA_FK_INJECTION`** via `C4_CAUSAL_FK_INJECTION` / `causal-fk-ownership-transfer-to-sa` on `PATCH /presets/{id}` field `$.data.user`, `PASS=4`, `SKIPPED_POLICY=1`, `unverified_ratio=0.00%`, `155 ms`), with matching `TD006` SARIF `error` alert.
  - **`directus/directus:10.13.2` (patched):** `exit 0` (`CONFIRMED=0`, `SUSPECTED=0`, `PASS=5`, `SKIPPED_POLICY=1`, `INCONCLUSIVE=0`, `0%` FPR, `unverified_ratio=0.00%`, `153 ms`).
- **120-Route Scale Stress (`internal/executor/scale_test.go`):** `TestScale_120Routes_ZeroFPR_And_ThreeRealVulns` executed `120` unique routes (`389` HTTP requests with `5–25ms` simulated server jitter, `8` workers) in `974.8 ms`, confirming all `3` planted vulnerabilities (`2x TD001` incl. Hybrid-Swap + `1x TD006`), `0%` FPR across `117` healthy routes (`unverified_ratio=1.85%`), and zero goroutine leaks.
- **Native Go Fuzz Hardening (`10s` per target):** Zero panics or canary leaks across `FuzzParseHAR` (`1,918,582` execs), `FuzzParseReader` (`1,772,510` execs), `FuzzFlattenJSON` (`514,420` execs), `FuzzNormalizeTemplate` (`1,987,438` execs), and `FuzzEvaluateProbe` (`354,612` execs).

---

## Contributing & Licensing

- Licensed under **Apache-2.0** (see [`LICENSE`](LICENSE), [`NOTICE`](NOTICE), and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)).
- All commits require a **DCO 1.1** sign-off (`git commit -s`, enforced by CI on PRs). See [`CONTRIBUTING.md`](CONTRIBUTING.md).
