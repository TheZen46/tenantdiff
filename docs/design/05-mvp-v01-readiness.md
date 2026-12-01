# 05 - Taglio Brutale MVP v0.1, Piano di Implementazione Verticale e Readiness Review (Zero-Code)

> **Stato:** Chiusura pre-produzione Fase 4 (allineata a Gate 3 / `ADR-001`..`ADR-005`, regime rigoroso ZERO CODE).
> **Vincoli rispettati:** Nessun codice sorgente o scaffolding; solo licenze OSI (`Apache-2.0` + `DCO 1.1`); ogni ipotesi non ancora validata empiricamente su container reali è marcata `[ASSUNZIONE NON VERIFICATA]`; ogni taglio esplicita **cosa sacrifica**.

---

## 1. Scope Freeze Chirurgico v0.1 (`IN v0.1` vs `OUT / v0.2+`)

### 1.1 Tabella di Congelamento Perimetro v0.1 (Inclusi i 7 Tagli Brutali di Fase 4)

| Area Funzionale | **IN v0.1 (Congelato: Non Negoziabile)** | **OUT / Rimandato a v0.2+ (Vietato in v0.1)** | **Cosa Sacrifica il Taglio v0.1** |
| :--- | :--- | :--- | :--- |
| **Acquisizione Traffico** | Reverse Proxy HTTP/1.1 passivo su `127.0.0.1` (`net/http/httputil`, `req.Host` preservato, zero MITM HTTPS, redazione in RAM) + specifica pubblica `trace.jsonl` v1.0 + **Secret-Tripwire**. | Converter `HAR 1.2 -> trace.jsonl`, MITM HTTPS proxy con CA dinamica, SDK *in-process* ufficiali multilingua, log ingestion staging, WebSocket/SSE/gRPC/`h2c`. | Sacrifica l'import diretto di file HAR browser e la cattura HTTPS remota senza proxy esterno, in cambio di 1 solo producer manutenibile da 1 persona. |
| **Protocolli & Formati Dati** | Esclusivamente **HTTP REST/JSON** (`application/json`, `*+json`), decodifica `UseNumber()` (preserva interi 64-bit > `2^53`). Tutto il resto -> `SKIPPED_POLICY (non-json-payload)`. | Diff su **CSV**, hash-diff su **binari opachi**, parser PDF/XLSX/DOCX, GraphQL AST/partial resolution, form HTML (`application/x-www-form-urlencoded`). | Sacrifica la copertura su export CSV, allegati binari/PDF e GraphQL pur di evitare parser fragili e dipendenze pesanti in v0.1. |
| **Allineamento & Deduplicazione** | `route_hint` + `tenant_context` esplicito `O(1)` + Exact-First Literal Intersection (con `Trace_B`) + normalizzazione deterministica ID (interi, UUID, ULID, hex `>= 16`); deduplicazione stretta **`K=1` canary-aware** (`pr-gate`) e **`K=N`** fisso (`nightly-deep`). | Joint Prefix-Trie con soglia Jaccard `Shape >= 0.70`, Auto-Discovery Hybrid-Swap `O(L)`, cap paginazione intelligente a 2 pagine con cursore opaco, parser OpenAPI 3.x (`target.openapi`). | Sacrifica l'inferenza magica su slug arbitrari (`/orgs/acme`) e la verifica automatica di pagina 2 con cursore opaco se pagina 1 è già stata campionata. |
| **Autenticazione & Sessione** | `auth.env` statico + comando singolo pre-run `acquire` in RAM (`argv`, zero shell, zero log `stdout`); **cookie statici senza jar stateful** (`Client.Jar = nil`, `Set-Cookie` mid-run ignorati); **`verify_url` obbligatorio senza `Trace_B`** (`exit 2`, salvo `--allow-unverified-auth`); **Auth Circuit Breaker** (`exit 2`). | Verbi `refresh` (Single-Flight Mutex / Epoch Versioning) e `sign` (stdio JSON-RPC HMAC/SigV4/DPoP), cookie jar stateful, blocco YAML `actors.<id>.auth.csrf` duplicato, blocco YAML `profiles.<name>` custom (solo 2 preset CLI: `pr-gate`, `nightly-deep`). | Sacrifica app con TTL token `< 90s` / `nightly-deep` lunghi o che ruotano cookie/CSRF a ogni richiesta (scattano `AUTH_BROKEN` -> `exit 2`). |
| **Oracolo Read-Side & Integrità** | `A1` Liveness Pre-Flight, `C1` (Canary Contract + Audit + `missing_canaries[]`), `C2` (Twin-Trace `V_shared_envelope`/`item` + `OWN_RESOURCE_COLLISION`), `C3` (`policy.admin_only`), `P_Neg` **solo** su `2xx` ambigui, `unverified_ratio <= 20%`, precedenza **`exit 1 > 2 > 0`**. | **Presigned URL Hijack** (S3/GCS/Azure SAS), **Existence Oracle `403` vs `404`** (`P_Neg` su `403`), LLM/AI-in-the-loop nel diffing. | Sacrifica rilevamento su URL S3 firmati e warning `SUSPECTED` per `403` vs `404` per proteggere il budget `<90s` e la semplicità dell'oracolo. |
| **Mutazioni Cross-Tenant** | `read-only` di default in `pr-gate`; `--allow-mutations` (`experimental`) solo con `localhost`/`ephemeral: true` + `Trace_B` presente + `GET` accoppiata con **guardia anti-filter-API** (`PUT`/`PATCH` seriali -> `DELETE` foglia-radice con soft-delete check) + Self-Mutation Control Probe su `R_B`. | **Best-Effort Restore su `R_A`** post `PUT`/`PATCH`, Sub-Action Parent Match, `POST` FK-injection / body owner-reassignment (es. Directus `CVE-2024-6534`), polling async `202`. | Richiede ambiente effimero resettato dal chiamante dopo `--allow-mutations`; esclude `POST`, `202` async e tampering su risorse proprie. |
| **Baseline & Output CI** | Lettura `tenantdiff.baseline.json` (fingerprint esatto `tdv1:`, `reason` obbligatorio) + `baseline add`; Terminale 10s + bilancio 100%; JSON v1.0; **SARIF 2.1.0** in stdlib con **`partialFingerprints` su `(method, route_template, attack_vector, actor_pair)`**; PoC `curl` sanitizzati e mascheramento scalari in `CI=true`. | `baseline prune`, `stale` detection, scadenze `expires_at` (`BASELINE_EXPIRED`), SARIF `suppressions` per `BASELINED`, web dashboard, DB persistente. | La rimozione di baseline obsolete è manuale in v0.1; nessuna UI proprietaria al di fuori di GitHub Code Scanning / terminale. |
| **Benchmark Tier-1** | **Grafana OSS** (`8.3.4` vs `8.3.5`, `CVE-2022-21713` reale REST + BFLA/Clean), **Directus** (`DB_CLIENT=sqlite3`, FPR Node.js + patch controllate `?fields=*` / `invoices` GET-paired), **Gitea Holdout Blind** (`1.25.4+`, Clean + 3 patch REST su `/api/v1/`). | Directus `CVE-2024-6534` (Tier-2/v0.2), Gitea `CVE-2026-20750` (escluso: Web HTML + `_csrf`, assenza REST project board `#36824`), Plane (`CVE-2026-27705`), Mattermost (`CVE-2026-18476`), Outline (`CVE-2026-41649`). | Tier-1 poggia su 1 solo CVE storico REST reale (`CVE-2022-21713`) + patch controllate su codice reale, rinunciando a stack distribuiti Postgres/Redis fino a Tier-2. |

### 1.2 Regola Vincolante di Change Control (Anti-Drift in Codifica)
1. **Divieto assoluto di feature silenziose:** durante la codifica delle Slice 1–7 è vietato aggiungere flag CLI, formati payload, meccanismi auth, euristiche di oracolo o dipendenze Go non elencate in **IN v0.1**.
2. **Procedura di eccezione obbligatoria:** qualsiasi modifica di perimetro richiede: (a) riapertura formale di un ADR; (b) evidenza di un blocker reale su Grafana o Directus; (c) **taglio compensativo equivalente** (`1 in -> 1 out`) o rinvio a `v0.2`.
3. **Congelamento `go.mod`:** ammesse esclusivamente `stdlib` + `go.yaml.in/yaml/v3` (`Apache-2.0`) o `github.com/goccy/go-yaml` (`MIT`); eventuale aggiunta di `spf13/cobra` (`Apache-2.0`) solo se esplicitamente approvata e verificata con `google/go-licenses/v2` (`CGO_ENABLED=0`).

---

## 2. Piano di Implementazione Verticale a 7 Slice Verificabili sul DAG Go

### 2.1 Grafo Aciclico (DAG) e Invarianti Anti-Ciclo

```mermaid
flowchart TD
    S1["Slice 1: internal/config + internal/trace (Canary, EscapedPath, UseNumber, Secret-Tripwire)"]
    S2["Slice 2: internal/recorder (Reverse Proxy HTTP Passivo su 127.0.0.1)"]
    S3["Slice 3: internal/auth + internal/align (Cookie Statici, ProbePlan K=1, Guardia Filter-API)"]
    S4["Slice 4: internal/executor Read-Only (Worker Pool, Liveness A1, Auth Circuit Breaker)"]
    S5["Slice 5: internal/oracle Read-Only (C1/C2/C3, V_shared, Gate 1 Grafana e Directus)"]
    S6["Slice 6: internal/executor + internal/oracle Write (--allow-mutations experimental, Gate 2 Directus)"]
    S7["Slice 7: internal/report + cmd/tenantdiff (SARIF partialFingerprints, Exit 0/1/2, Freeze rc1, Gitea Holdout)"]

    S1 --> S2
    S1 --> S3
    S2 --> S7
    S3 --> S4
    S4 --> S5
    S5 --> S6
    S6 --> S7
```

**3 Invarianti Architetturali Anti-Ciclo (verificati da `architect-agent`):**
1. **`internal/trace` come sede unica di canonicalizzazione e JSON flattening (`UseNumber()`):** sia `align` (tracce) sia `oracle` (risposte live) usano la stessa identica funzione per estrarre path/valori JSON e preservare `EscapedPath` + ordine query, impedendo sia divergenze semantiche sia dipendenze circolari fra `align` e `oracle`.
2. **`internal/auth` isolato da `trace` e `align` + Guardia Anti-Filter-API confinata in `internal/align`:** `auth` riceve `verify_url` come semplice stringa da `executor` (che la risolve combinando config o `Trace_B`), e `align` produce `MutationPair` già validati dalla guardia anti-filter-API così che `executor` non debba mai risalire a euristiche di pairing.
3. **`oracle.RunResult` disaccoppia `internal/report` da `internal/executor`:** `oracle` definisce i tipi terminali (`Verdict`, `RunResult`, contatori `SKIPPED_BUDGET`/`AUTH_BROKEN`), consentendo a `report` di generare SARIF/JSON/Terminale senza importare `executor`.

### 2.2 Specifica delle 7 Slice e Test Obiettivi Sui 3 Rischi Go Insidiosi

| Slice | Pacchetti Go | Perimetro Esatto | Criterio di Accettazione Oggettivo (Gate della Slice) | Esclusioni Esplicite |
| :--- | :--- | :--- | :--- | :--- |
| **1** | `internal/config`, `internal/trace` | Config YAML + `baseline.json` (`tdv1:`), **`verify_url` obbligatorio senza `Trace_B`**, parser streaming `trace.jsonl`, **Secret-Tripwire**, preservazione `EscapedPath`/`RawPath`/query ordinate (no `url.Values`), flattener JSON `UseNumber()` (interi 64-bit > `2^53`), `non-json-payload` filter. | `go test -race`: rigetto 100% config invalide e `Secret-Tripwire` CI (`exit 2`); test su `%2F`/`%2B`, query PostgREST (`?tag=b&tag=a`) e due ID 64-bit oltre `2^53` distinti; `google/go-licenses/v2` + `CGO_ENABLED=0` verdi. | Rete HTTP, proxy, auth, align, replay, SARIF. |
| **2** | `internal/recorder` | Reverse Proxy HTTP/1.1 passivo su `127.0.0.1` (`httputil.ReverseProxy`), preservazione `req.Host` (no clobbering `SetURL`), redazione in RAM su `trace.jsonl` (`0600`), cap `256 KiB`, filtro `OPTIONS`/static/auth. | Test `httptest` (`-race`): upstream riceve `r.Host == "acme.app.local:8080"`, zero header/cookie auth in `trace.jsonl` + **test reale Docker:** cattura `Trace_A` e `Trace_B` su **Grafana `8.3.5`** `[ASSUNZIONE NON VERIFICATA]`. | MITM HTTPS, HAR converter (v0.2), replay, oracolo. |
| **3** | `internal/auth`, `internal/align` | `auth`: `auth.env` + `acquire` pre-run (`argv`), **cookie statici (`Client.Jar = nil`, `Set-Cookie` ignorato)**, `req.Host != req.URL.Host`, `http.ErrUseLastResponse`, Circuit Breaker (`AUTH_BROKEN`). `align`: `route_hint`, Exact-First, regex ID, `K=1` canary-aware, `tenant_context` `O(1)`, **guardia anti-filter-API** (`len(write.query)==0` vs `>0`), ordinamento deterministico `ProbePlan`. | Test `httptest` `auth`: verifica `r.Host`, mancata persistenza `Set-Cookie` -> `AUTH_BROKEN`, `302 -> /login` non seguito. Test `align`: 50 mescolamenti casuali -> `ProbePlan` identico byte-per-byte; 4 test sulla guardia anti-filter-API (`PATCH /items/42` + `GET /items/42?fields=*` = accoppiato; `PATCH /items?id=eq.42` + `GET /items` = `SKIPPED_UNPAIRED`; `+ GET /items?id=eq.42` = accoppiato). | `refresh`/`sign` (v0.2), esecuzione replay parallela, classificazione `C1`–`C4`. |
| **4** | `internal/executor` *(Read-Only)* | Pre-Flight Gate (`verify_url` obbligatorio senza `Trace_B` -> `exit 2` salvo `--allow-unverified-auth`, `A != B`), Worker Pool Read-Only, `A1` Liveness, Lazy Cascade (`P_B_cross`, `P_Anon`, `P_Neg` solo su `2xx`, `P_B_own`, `P_A2`), budget `<90s` + `SKIPPED_BUDGET`. | `go test -race` con 16 worker concorrenti: test `A1` morto -> `INCONCLUSIVE`; test budget `200ms` (0 goroutine leak, esatta contabilità `SKIPPED_BUDGET`); test race `CONFIRMED` + `AUTH_BROKEN` -> drain completato ed esito `exit 1` (`1 > 2 > 0`). | `--allow-mutations` (Slice 6), regole complete `C1`–`C3` (Slice 5), SARIF. |
| **5** | `internal/oracle` *(Read-Only)* | `V_vol`, `V_shared_envelope`/`item` (`card >= 1`), `Input_Tokens`, `V_excl_A_strong`/`weak`, `OWN_RESOURCE_COLLISION`, `C1`/`C2`/`C3`, Canary Audit corretto (`missing_canaries[]`), `unverified_ratio` su `E_eval + INCONCLUSIVE + SKIPPED_BUDGET`. | 1) Unit test anti-FP (`/me`, `[]`, campi volatili, `SOFT_DENY`, sequential ID Hybrid-Swap). 2) **Benchmark Gate #1 (Read-Only):** **Grafana `8.3.4` (`CVE-2022-21713`) -> `CONFIRMED`**; **Grafana `8.3.5` + Directus sano -> `0` FP `CONFIRMED`**, `unverified_ratio <= 20%`; patch controllate Directus Read/Partial/Hybrid/BFLA -> `100%` `CONFIRMED` `[ASSUNZIONE NON VERIFICATA]`. | `--allow-mutations` (Slice 6), **qualsiasi run su Gitea (sigillato!)**. |
| **6** | `internal/executor`, `internal/oracle` *(Write)* | `--allow-mutations` (`experimental`): guardia `localhost`/`ephemeral: true` + `Trace_B` (`exit 2`), `Control Probe R_B` (`PATCH`/`PUT`), `PATCH`/`PUT` seriali (no restore `R_A`), `DELETE` foglia-radice con soft-delete diff, `ETag`/`If-Match`, `C4`. | Unit/integration test (`200` silent-ignore -> `PASS`, `403 CSRF` su `R_B` -> `INCONCLUSIVE`, `422` -> `UNVERIFIABLE`/altra `R_B`, soft-delete `200` -> `CONFIRMED`) + **Benchmark Gate #2 su Directus (`PATCH`/`DELETE` GET-paired su `invoices`)** con reset SQLite -> `100%` `CONFIRMED`, `0` FP su sano `[ASSUNZIONE NON VERIFICATA]`. | Directus `CVE-2024-6534` (v0.2), restore `R_A`, **qualsiasi run su Gitea**. |
| **7** | `internal/report`, `cmd/tenantdiff` | Report terminale 10s + bilancio 100%, JSON v1.0, **SARIF 2.1.0** (`partialFingerprints` su `(method, route_template, attack_vector, actor_pair)`), PoC `curl` sanitizzati (`CI=true`), CLI completa + `exit 0/1/2`, build statiche. | 1) Golden test SARIF con 10 permutazioni e ID effimeri diversi -> `partialFingerprints` invariante, 0 segreti/valori. 2) Verifica empirica `exit 0`/`1`/`2` + 3 rami Canary Audit su Grafana + Directus + runtime PR-Gate **`< 90s`**. 3) **Hard Freeze `v0.1.0-rc1` -> Sblocco Una-Tantum Gitea Holdout Blind** (`0` FP su `1.25.4+`, report grezzo integrale delle 3 patch REST senza tuning post-hoc). | Nuove feature da Gitea (rinviate a v0.2), HAR converter. |

---

## 3. Kill Criteria (8 Soglie Oggettive di Stop / Pivot)

| ID | Kill Criterion | Soglia Numerica Esatta | Checkpoint di Misura | Azione Obbligatoria (**STOP vs PIVOT**) | Cosa Sacrifica |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **KC-1** | **Precision Collapse (FPR su Clean Negative)** | **`FPR_CONFIRMED > 0%`** (`>= 1` FP `CONFIRMED` su Grafana `8.3.5`, Directus sano o Gitea `1.25.4+`) | Fine Slice 5, Slice 6 e Holdout Gitea (Slice 7) | **HARD STOP al rilascio.** Vietate eccezioni ad-hoc: fix generico obbligatorio nell'oracolo. Se accade su Gitea, l'holdout decade e serve un nuovo target vergine. | Data di rilascio e possibile degrado di `C2` verso `SUSPECTED`. |
| **KC-2** | **Sfondamento Budget PR-Gate** | **`runtime(tenantdiff check pr-gate) > 90s`** su un target Tier-1 (`<= 60` rotte su `ubuntu-latest`) OPPURE `p95 > 1.5s/route` | Benchmark CI su `ubuntu-latest` (Slice 5 e `rc1`) | **PIVOT scheduler:** disabilitare escalation non essenziali; se resta `> 90s`, **PIVOT prodotto** (rilascio v0.1 come Nightly/Post-Merge Scanner, togliendo "PR-Blocking Gate"). | Posizionamento sincrono PR-Blocking oppure copertura `C2` secondaria. |
| **KC-3** | **Collasso Integrita' (`unverified_ratio`)** | **`unverified_ratio > 20%`** oppure **`E_eval == 0`** su `>= 1` target Tier-1 con harness conforme | Benchmark Gate #1 (Slice 5) e #2 (Slice 6) | **HARD STOP feature nuove.** Fix su maschera volatilità (`Path_vol`), backoff `429` o stabilità `A1` prima della slice successiva. | Velocità worker pool o tempi di consegna della slice successiva. |
| **KC-4** | **Fallimento Auth Stateless su App Reali** | **`>= 2` su 3 target Tier-1** scattano `AUTH_BROKEN` (`exit 2`) entro `< 90s` (`pr-gate`) o `< 300s` (`nightly`) per `Set-Cookie`/CSRF ruotati | Integrazione container reali (Slice 2–6) | **PIVOT `ADR-002`:** anticipare cookie jar/refresh controllato in v0.1 **e tagliare interamente `--allow-mutations` da v0.1** per restare nel budget di 1 maintainer. | Copertura mutazioni `C4` (`TD005`) spostata a v0.2. |
| **KC-5** | **Sterilita' di `--allow-mutations` GET-Paired** | **`> 70%` delle mutazioni reali** cade in `SKIPPED_UNPAIRED`/`UNVERIFIABLE` su Directus+Gitea, OPPURE Control Probe `R_B` fallisce su `>= 2` target | Fine Slice 6 su Directus e/o Slice 7 su Gitea | **STOP e taglio netto:** rimuovere `--allow-mutations` da `v0.1.0` e spedire `v0.1.0` **100% Read-Only** (`C1`–`C3`), evitando un flag sperimentale inefficace. | Rilevamento write/delete cross-tenant rimandato a v0.2. |
| **KC-6** | **Mancata Generalizzazione su Holdout Blind** | **`TPR_Holdout_Blind < 60%`** sulle 3 patch REST di Gitea a freddo su `v0.1.0-rc1` | Fase C Holdout Blind (Slice 7) | **STOP al tag `v0.1.0` stabile:** vietato tuning post-hoc su Gitea; rilasciare `v0.1.0-alpha` con post-mortem pubblico e **PIVOT oracolo** prima di validare `rc2` su nuovo holdout. | Milestone stabile `v0.1.0` e tempistiche di lancio. |
| **KC-7** | **Sforamento Budget da 1 Maintainer** | Una Slice supera **`2x` lo sforzo stimato**, OPPURE `internal/` supera **`8.000` LOC Go** (test esclusi) o **`> 3` dipendenze dirette** in `go.mod` | Checkpoint a fine di ogni Slice 1–7 | **STOP scope residuo:** congelare il nucleo Read-Only già funzionante, tagliare `--allow-mutations` ed euristiche extra da v0.1 e rilasciare subito. | Ampiezza funzionale v0.1 in favore della sostenibilità. |
| **KC-8** | **Attrito Onboarding ("Time-to-First-Valid-Run")** | Configurare `tenantdiff.yaml` + Canary + `acquire` + proxy su nuova app REST fino al primo `exit 0`/`1` richiede **`> 45 min`** o **`> 60` righe YAML** | Dry-run cronometrato su Gitea e primo beta tester | **PIVOT UX pre-lancio:** sospendere nuove regole oracolo e semplificare diagnostica `exit 2` + configurazione prima dell'annuncio pubblico. | Tempo dedicato a copertura ulteriore spostato sull'adozione iniziale. |

---

## 4. Checklist Operativa di Pre-Lancio Open Source (`v0.1.0`) e Rischi Residui

### 4.1 Layout Concettuale del Repository `tenantdiff` (Zero Scaffolding)
- **Radice repository:** `LICENSE` (`Apache-2.0`), `NOTICE`, `THIRD_PARTY_NOTICES`, `README.md` (con risultati benchmark reali disaggregati e limiti noti), `CONTRIBUTING.md` (`DCO 1.1` + `inbound=outbound`), `SECURITY.md`, `CHANGELOG.md`, `go.mod` / `go.sum`.
- **Sorgenti applicativi:** `cmd/tenantdiff/` e i soli 8 pacchetti `internal/` del DAG (`config/`, `trace/`, `recorder/`, `align/`, `auth/`, `oracle/`, `executor/`, `report/`).
- **Documentazione:** `docs/adr/` (`ADR-001`..`ADR-005`), `docs/design/` (`01`..`05`), `docs/usage/` (guida CI PR-Gate `<90s` e guida 4 precondizioni *in-process*).
- **Workflow CI / Release:** test + `-race` + `CGO_ENABLED=0`, license/vuln check, DCO PR check, build riproducibile multi-OS.
- **Repository esterno separato (`tenantdiff-benchmarks`):** harness Docker isolati per Grafana, Directus e Gitea Holdout Blind + report grezzi pubblici.

### 4.2 Checklist Bloccante Pre-Tag `v0.1.0`

| Categoria | Voce di Verifica Obbligatoria | Stato Richiesto |
| :--- | :--- | :--- |
| **Legal & Licensing** | `LICENSE` contiene il testo ufficiale integrale **`Apache-2.0`** senza clausole custom. | **OBBLIGATORIO** |
| **Legal & Licensing** | `NOTICE` di progetto presente + `THIRD_PARTY_NOTICES` generato via `github.com/google/go-licenses/v2` (Sezione 4(d) `Apache-2.0`). | **OBBLIGATORIO** |
| **Legal & Licensing** | Gate CI `google/go-licenses/v2` in allowlist strict (`Apache-2.0`, `MIT`, `BSD-2/3-Clause`, `ISC`; blocco duro su `GPL`/`AGPL`/`LGPL`/`MPL`/`BSL`/`SSPL`/`UNKNOWN`). | **OBBLIGATORIO** |
| **Governance** | `CONTRIBUTING.md` con **`DCO 1.1`** (`Signed-off-by`), `inbound=outbound`, istruzioni per Web UI GitHub, nessun CLA; check DCO richiesto su ogni PR. | **OBBLIGATORIO** |
| **Sicurezza** | `SECURITY.md` con canale privato GitHub Security Advisories, SLA realistico 1 maintainer, perimetro zero-segreti nei trace/SARIF e disclaimer uso autorizzato. | **OBBLIGATORIO** |
| **Qualità & Build** | `CGO_ENABLED=0` su `linux/amd64`, `linux/arm64`, `darwin/arm64`, `windows/amd64`; `go test -race ./...` verde; **`govulncheck`** verde; `go vet` pulito. | **OBBLIGATORIO** |
| **Release Riproducibile** | Tag `v0.1.0` compilato con `-trimpath` + archivi statici + `checksums.txt` SHA-256 (SBOM SPDX/CycloneDX e GitHub Artifact Attestations opzionali a costo zero `[ASSUNZIONE NON VERIFICATA]`). | **OBBLIGATORIO** |
| **Anti-"AI Toy" Gate** | Tutte le 7 Slice verdi + Holdout Blind Gitea sbloccato dopo `v0.1.0-rc1` con `0` FP `CONFIRMED` sui 3 Clean Negative, verifica `exit 0`/`1`/`2`, `unverified_ratio <= 20%`, runtime `< 90s` e report pubblici grezzi. | **OBBLIGATORIO (GO / NO-GO)** |

### 4.3 I 3 Rischi Residui Concreti al Momento del Gate 4 (Go / No-Go)

1. **Rischio Residuo #1: Attrito reale di adozione CI non ancora testato su pipeline di terze parti:** `[ASSUNZIONE NON VERIFICATA]` i benchmark su container locali dimostrano che il motore funziona, ma non provano ancora quanti team accettino DB senza rollback per-test, `verify_url` esplicito e manutenzione del Canary Contract rispetto a 40 righe di test nativi + Postgres RLS.
2. **Rischio Residuo #2: Fragilità empirica di `C2` (`HighEntropy` senza canary) come fonte #1 di FP:** `[ASSUNZIONE NON VERIFICATA]` mentre `C1` e `C3` sono deterministici, `C2` dipende da soglie di entropia non calibrate su API reali (rischio di FP su lingue/testi lunghi diversi fra Tenant A e B -> mitigabile restringendo `C2` ai soli ID opachi globali se scatta `KC-1`).
3. **Rischio Residuo #3: Copertura a 1 solo CVE storico REST reale (`Grafana CVE-2022-21713`) + reset SQLite a caldo:** esclusi Directus `CVE-2024-6534` (body owner-reassignment v0.2) e Gitea `CVE-2026-20750` (Web UI HTML + `_csrf`), v0.1 si appoggia a 1 solo CVE storico non modificato più patch controllate su codice reale; inoltre `[ASSUNZIONE NON VERIFICATA]` la copia a caldo del file SQLite `<50 ms` va verificata nella prima settimana contro eventuali lock/cache RAM dei demoni (fallback previsto: stop/copia/start del container).
