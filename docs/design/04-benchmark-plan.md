# 04 - Piano di Valutazione Benchmark Tier-1, Holdout Blind e Criteri Go/No-Go (v0.1)

> **Stato:** Specifica formale congelata per v0.1 (allineata a Gate 3 Opzione A Pulita / `ADR-005`, regime ZERO CODE).
> **Vincoli rispettati:** Nessun mock sintetico nei KPI pubblici; separazione rigida tra CVE storici reali e patch controllate; Directus `CVE-2024-6534` spostato a Tier-2/v0.2; Gitea `CVE-2026-20750` escluso (superficie Web HTML + `_csrf`).

---

## 1. Architettura del Repository Esterno `tenantdiff-benchmarks`

- **Isolamento legale e black-box assoluto:** tutto il codice degli harness vive nel repository separato `tenantdiff-benchmarks` (`Apache-2.0`). I container target (`Grafana OSS` `AGPL-3.0`, `Directus` `BSL 1.1`, `Gitea` `MIT`) vengono eseguiti esclusivamente come processi black-box esterni interrogati via HTTP, senza mai importare codice o librerie di terzi dentro `tenantdiff`.
- **Topologia CI su runner standard (`ubuntu-latest`):** un job matrix isolato per singolo target (picco stimato `<= 1.5 GB` RAM, `<= 4 GB` disco, durata job totale `<= 5 min`, runtime `tenantdiff check` `< 90s` `[ASSUNZIONE NON VERIFICATA]`).
- **Bootstrap e cattura conformi a v0.1:** il seeding crea `tenant_a`, `tenant_b`, `role_low` e risorse pubbliche/vuote esclusivamente tramite API/CLI ufficiali dell'app (nessun `INSERT` SQL fragile). Tutto il traffico funzionale passa attraverso il **Reverse Proxy HTTP passivo locale** di `tenantdiff` producendo `trace_a.jsonl` e `trace_b.jsonl`. Le credenziali usano env statiche o comando pre-run `acquire` (cookie statici senza jar stateful, `verify_url` esplicito).
- **Reset stato rapido via snapshot SQLite `[ASSUNZIONE NON VERIFICATA]`:** consolidamento WAL post-bootstrap e copia del file SQLite pulito tra il run Read-Only e il run `--allow-mutations` (I/O locale `< 50 ms`, con fallback obbligatorio a **stop/copia/start del container** qualora il demone target mantenga file handle aperti o cache in RAM).

```mermaid
flowchart TD
    A["1. Avvio Container Pinned (Single-Container + SQLite)"] --> B["2. Healthcheck HTTP e Bootstrap via API/CLI Ufficiale"]
    B --> C["3. Consolidamento WAL e Snapshot File SQLite Pulito"]
    C --> D["4. Cattura Trace_A e Trace_B via Reverse Proxy Passivo Locale"]
    D --> E["5. Run Read-Only PR-Gate (Profilo A-Only con verify_url e Profilo Twin-Trace)"]
    E --> F{"Canary Audit + Exit Code"}
    F --> G["6. Ripristino Snapshot SQLite Pulito (o stop/copia/start container)"]
    G --> H["7. Run Nightly (--allow-mutations experimental, exact-URL GET)"]
    H --> I["8. Raccolta Metriche: FPR, TPR (CVE vs Patch), unverified_ratio, Latenza CLI"]
```

---

## 2. Scheda dei 3 Target Tier-1 (Opzione A Pulita)

| Target (Single-Container + SQLite) | Versioni / Tag Pinned | Classi Coperte & Superficie REST JSON | Risorse Clean Negative (`0` FP) | Stato CVE & Note Tecniche |
| :--- | :--- | :--- | :--- | :--- |
| **1. Grafana OSS** (`AGPL-3.0` black-box, **Training #1**) | `grafana/grafana:8.3.4` (vuln) vs `8.3.5` (fix) `[ASSUNZIONE NON VERIFICATA: check tag su Docker Hub]` | **`CVE-2022-21713` (CVE reale):** Read IDOR e Partial Metadata Leak su `/api/teams/:teamId`, `/api/teams/search`, `/api/teams/:teamId/members` (con flag `editors_can_admin`). + Variante controllata BFLA/Unauth su route admin REST (`/api/org/users`, `/api/datasources`). | `8.3.5` pulito: `/api/health`, `/api/frontend/settings`, `/api/user` (`/me`), ricerca folder vuota (`[]`), campi volatili (`uid`, `updated`, `ETag`). | **Unico CVE storico reale REST JSON non modificato nel corpus Tier-1 v0.1.** |
| **2. Directus** (`BSL 1.1` black-box non-prod, **Training #2: Node.js Real-App FPR & Controlled Patch**) | `directus/directus` (tag stabile v10.13.x / recente da fissare su registry) `[ASSUNZIONE NON VERIFICATA]` | **Patch/RBAC controllati su stack Node.js reale:** Partial Field Leak (`?fields=*`), **guardia anti-filter-API** (`GET /items/invoices/{id}?fields=*` accoppiata a `PATCH`/`DELETE /items/invoices/{id}`), Hybrid-Swap via `tenant_context`, BFLA `OrgA_Viewer` e Unauth `Public`. | Istanza RBAC multi-tenant sana: `/server/info`, `/items/public_catalog`, `/users/me`, `archived_notes` vuota (`[]`), `date_updated`. | **`CVE-2024-6534` spostato esplicitamente a Tier-2 / v0.2** (vettore *owner reassignment* nel body `id_B -> user: A`, fuori scope v0.1). |
| **3. Gitea** (`MIT` 100% OSI, **HOLDOUT BLIND**) | `gitea/gitea:1.25.4+` (tag stabile `MIT` confermato su registry `[ASSUNZIONE NON VERIFICATA]`) | **3 Patch REST JSON Controllate (<10 righe, riportate separatamente):** P1 Read/Hybrid-Swap/Partial Leak su `/api/v1/orgs/{org}/...`; P2 Write `PATCH`/`DELETE` exact-URL GET-paired su label/webhook; P3 BFLA/Unauth su route admin org. | `1.25.4+` pulito: `/api/v1/version`, repo pubblico `public-org/docs`, `/api/v1/user`, `/api/v1/orgs/org-beta/hooks` (`[]`), `updated_at`, `sha`, `etag`. | **`CVE-2026-20750` escluso da v0.1:** verifica API Gitea conferma che i project board di org vivono sulla Web UI (`routers/web/org/`, HTML + `_csrf`, assenza copertura REST completa tracciata in `#36824`). |

---

## 3. Protocollo Anti-Leakage per l'Holdout Blind (Gitea)

```mermaid
flowchart LR
    A["Fase A: Tuning SOLO su Grafana e Directus (Gitea mai eseguito)"] --> B["Fase B: Hard Freeze v0.1.0-rc1 + Canary Contract e Attese Pre-Registrate"]
    B --> C["Fase C: Esecuzione Una-Tantum a Freddo su Gitea"]
    C --> D["Fase D: Pubblicazione Integrale Grezza (ZERO Tuning Post-Holdout)"]
```

1. **Fase A (Isolamento assoluto):** nessuna traccia di Gitea entra nello sviluppo/tuning delle euristiche di normalizzazione, volatilità o entropia di v0.1.
2. **Fase B (Hard Freeze):** congelamento del commit `v0.1.0-rc1`, dei file `tenantdiff.yaml` (scritti usando solo la documentazione utente pubblica) e della matrice delle attese di Gitea.
3. **Fase C (Run una-tantum a freddo):** esecuzione sia Read-Only sia `--allow-mutations` su Gitea salvando report JSON, SARIF, exit code, `unverified_ratio` e latenza.
4. **Fase D (Gestione onesta degli errori):**
   - Se emerge `>= 1` Falso Positivo `CONFIRMED` sul Clean Negative (`1.25.4+`): **rilascio v0.1 bloccato**. L'eventuale fix nell'oracolo deve essere generico (mai una regola ad-hoc su path/campi Gitea), e nel report di rilascio va dichiarato che Gitea è stato rieseguito *post-fix non più blind* (oppure si valida `rc2` su un nuovo target blind).
   - Se emergono Falsi Negativi o `unverified_ratio > 20%` sui casi positivi: **zero ritocchi al codice v0.1**; i dati reali e l'analisi delle cause vengono pubblicati integralmente e pianificati per v0.2 su un nuovo Holdout Blind vergine (es. Outline).

---

## 4. Criteri Oggettivi Go/No-Go per `v0.1.0` e Roadmap Tier-2

### 4.1 Tabella Soglie Go/No-Go

| Metrica | Ambito | Soglia Obbligatoria | Tipo Gate |
| :--- | :--- | :--- | :--- |
| **FPR `CONFIRMED` su Clean Negative** | Grafana `8.3.5`, Directus sano, Gitea `1.25.4+` (Single-Trace con `verify_url` & Twin-Trace) | **`0%` (zero falsi positivi `CONFIRMED`)** | **HARD BLOCKER (NO-GO)** |
| **TPR: CVE Storico Reale REST** *(colonna separata)* | Grafana **`CVE-2022-21713`** (Read BOLA / Partial Metadata Leak) | **`CONFIRMED` (`exit 1`) su `8.3.4`; `PASS` (`exit 0`) su `8.3.5`** | **HARD BLOCKER (NO-GO)** |
| **TPR: Patch Controllate Training** *(colonna separata)* | Grafana + Directus (Read, Hybrid-Swap, Partial Leak `?fields=*`, Unauth, BFLA, Write GET-paired su `invoices`) | **`100%` `CONFIRMED`** | **HARD BLOCKER (NO-GO)** |
| **TPR: Holdout Blind (Gitea P1, P2, P3)** *(colonna separata)* | Gitea `1.25.4+` (esecuzione a freddo su `/api/v1/`) | Target **`>= 80%` `CONFIRMED`** (vedi Kill Criterion `KC-6` `< 60%`) `[ASSUNZIONE NON VERIFICATA]` | **Qualitativo / Stop `rc1` sotto `60%`** |
| **`unverified_ratio`** | Tutti i run Clean Negative & Training (`(INCONCLUSIVE + SKIPPED_BUDGET) / (E_eval + INCONCLUSIVE + SKIPPED_BUDGET)`) | **`<= 20%`** | **HARD BLOCKER (NO-GO)** |
| **Runtime PR-Gate `tenantdiff check`** | Solo esecuzione CLI Read-Only `K=1` (escluso boot Docker e cattura suite E2E) | **`< 90 secondi`** `[ASSUNZIONE NON VERIFICATA]` | **HARD BLOCKER (NO-GO)** |
| **Verifica Exit Code `0`/`1`/`2` & Canary Audit** | Test matrice negativa su container reali | **100% passati tutti e 6 i casi sotto** | **HARD BLOCKER (NO-GO)** |

### 4.2 Matrice di Verifica Obbligatoria Exit Code e Canary Audit

| Scenario Benchmark Negativo / Positivo | Exit Code Atteso | Regola Verificata |
| :--- | :---: | :--- |
| 1. Clean Negative (`Grafana 8.3.5`, `Directus sano`, `Gitea 1.25.4+`) | **`exit 0`** | `CONFIRMED == 0`, `unverified_ratio <= 20%` |
| 2. Vulnerability Hit (`Grafana 8.3.4` + scenari positivi) | **`exit 1`** | `CONFIRMED >= 1` (vince su `exit 2` anche se `degraded: true`) |
| 3. Canary Audit: **Canary dichiarati >= 1, ma `0` presenti in `A1`** | **`exit 2`** | Config drift bloccato (Correzione ADR-003 #1 ramo a) |
| 4. Canary Audit: **`0` canary dichiarati E `Trace_B` assente** | **`exit 2`** | Oracolo privo di ancora bloccato (Correzione ADR-003 #1 ramo b) |
| 5. Canary Audit: **`0` canary dichiarati MA `Trace_B` presente (Twin-Trace puro)** | **`exit 0` (o `1` se trova BOLA)** | **NON blocca il run** (Correzione ADR-003 #1 garantita) |
| 6. Auth/Harness Collapse (`token A` revocato -> `unverified_ratio > 20%` o `E_eval == 0`; assenza `verify_url` senza `Trace_B`; `Secret-Tripwire` su `trace.jsonl`) | **`exit 2`** | Anti-falso-verde e sicurezza credenziali |

### 4.3 Roadmap Tier-2 e Risultati Benchmark `v0.2.0`
- **Directus `CVE-2024-6534` (`GHSA-3fff-gqw3-vj86`, validazione reale Docker verificata in [Run 47071406013](https://github.com/TheZen46/tenantdiff-benchmarks/actions/runs/47071406013)):** eseguito con ruoli vanilla `app_access: true` (nessuna regola custom su `directus_presets`) su `directus/directus:10.13.0` (`<= 10.13.1` affetto per GHSA-3fff-gqw3-vj86) vs `directus/directus:10.13.2` (patched):
  - **`10.13.0` (vulnerabile):** `exit 1` (`CONFIRMED=1` **`TD006` `C4_CAUSAL_FK_INJECTION`** / `causal-fk-ownership-transfer-to-sa` su `PATCH /presets/{id}` campo `$.data.user`, `PASS=4`, `SKIPPED_POLICY=1`, `unverified_ratio=0.00%`, `155 ms`) + alert SARIF `TD006` (`level: "error"`).
  - **`10.13.2` (patched):** `exit 0` (`CONFIRMED=0`, `SUSPECTED=0`, `PASS=5`, `SKIPPED_POLICY=1`, `INCONCLUSIVE=0`, **`0%` FPR**, `unverified_ratio=0.00%`, `153 ms`).
- **Stress Test 120 Rotte (`internal/executor/scale_test.go`):** `TestScale_120Routes_ZeroFPR_And_ThreeRealVulns` verificato in `974.8 ms` (`389` richieste con jitter `5-25ms`, `8` worker, `120` rotte uniche, `CONFIRMED=3` [`2x TD001` + `1x TD006`], `PASS=103`, `SKIPPED_EMPTY=8`, `SKIPPED_POLICY=4`, `INCONCLUSIVE=2`, `unverified_ratio=1.85%`, `6157 KB` alloc, goroutine `3 -> 2`).
- **Target Futuri Post-`v0.2`:**
  - **Plane** (Django + Postgres + Redis + MinIO, `CVE-2026-27705` `PATCH` asset cross-workspace): validazione stack multi-servizio e **Presigned URL Hijack**.
  - **Mattermost** (Go + Postgres, `CVE-2026-18476` incoming webhook cross-team): side-effect cross-team persistenti.
  - **Outline** (Node + Postgres + Redis, `CVE-2026-41649` `shares.create` IDOR): nuovo **Holdout Blind**.
