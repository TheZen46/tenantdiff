# 01 - Architettura a Componenti, Data Flow e Macchina a Stati del Runner (v0.1)

> **Stato:** Specifica tecnica congelata per v0.1 (allineata a Gate 3 / Fase 4 / `ADR-001`..`ADR-004`, regime rigoroso ZERO CODE).

---

## 1. Architettura a Componenti del Binario Go Stateless

Il binario `tenantdiff` è un eseguibile statico singolo Go (`CGO_ENABLED=0`) basato su filosofia **Stdlib-First**, senza database persistente, senza server di controllo e senza plugin ABI dinamici. La struttura dei pacchetti forma un **DAG aciclico rigoroso** (zero dipendenze circolari):

| Modulo Go | Responsabilità Singola | Dipende Da | Confine Netto & Invarianti Anti-Ciclo v0.1 |
| :--- | :--- | :--- | :--- |
| `internal/config` | Caricamento e validazione fail-fast (`exit 2`) di `tenantdiff.yaml`, `tenantdiff.baseline.json`, Canary Contract, `policy.shared_endpoints`/`admin_only`, `max_inconclusive_ratio` (`0.20`). | Nessuno (foglia) | Immutabile dopo validazione iniziale. |
| `internal/trace` | Parser NDJSON streaming `trace.jsonl`, validazione schema v1.0, **Secret-Tripwire**, normalizzazione retry/polling, **sede unica** del canonicalizzatore `EscapedPath`/query e del **flattener JSON tipizzato** (`UseNumber()` per preservare ID > `2^53`). | `internal/config` | Abort immediato (`exit 2`) su Secret-Tripwire in CI o file Git non ignorato; evita duplicazione/cicli tra `align` e `oracle`. |
| `internal/recorder` | Reverse Proxy HTTP/1.1 passivo su loopback (`127.0.0.1`), forwarding 1:1 con `req.Host` preservato, filtro rumore (`OPTIONS`/static/auth) e redazione streaming in scrittura su `trace.jsonl`. | `internal/trace`, `internal/config` | Zero dipendenza da `align`, `auth`, `executor`, `oracle`. Nessun MITM HTTPS. |
| `internal/har` | *(v0.2.0)* Converter HAR 1.2 -> `trace.jsonl` con base64 decode selettivo e redazione preventiva 0-hit sul Secret-Tripwire. | `internal/trace` | Foglia isolata del DAG: zero dipendenze da `align`, `auth`, `oracle`, `executor`. |
| `internal/align` | Allineamento deterministico (`route_hint`, Exact-First Literal Intersection con `Trace_B`, regex ID non ambigui), deduplicazione stretta `K=1` canary-aware, Hybrid-Swap `O(1)` via `tenant_context` esplicito, **sede unica** della guardia anti-filter-API (`MutationPair` incl. Sub-Action Parent Match v0.2). | `internal/trace`, `internal/config` | Funzione pura deterministica in memoria: zero chiamate di rete. |
| `internal/auth` | Caricamento `auth.env` statiche, esecuzione `acquire`/`refresh` via `argv` (Single-Flight Mutex + `epoch` v0.2, zero logging `stdout`), `SessionManager` isolato per attore (`Client.Jar = nil`) con `session_mode: cookie_jar` e rotazione CSRF opt-in, estrazione `IdentityIDs` su `verify_url`, trasporto `DialTarget` vs `req.Host`, stato atomico **Auth Circuit Breaker** (`HEALTHY`/`AUTH_BROKEN`). | `internal/config` | **NON importa `trace` o `align`:** riceve `verify_url` come stringa esterna da `executor`. |
| `internal/oracle` | Classificatore Precision-First JSON-only (`CONFIRMED`, `SUSPECTED`, `PASS`, `BASELINED`, `INCONCLUSIVE`, `SKIPPED_*`), calcolo `V_vol`, `V_shared_envelope`, `V_shared_item`, `V_excl_A_strong`/`weak`, `OWN_RESOURCE_COLLISION`, `C1`–`C4` (incl. `TD006` FK-Injection, Sub-Action state diff e `202` polling v0.2); definisce i tipi terminali `Verdict` e `RunResult`. | `internal/trace`, `internal/align`, `internal/config` | Funzione pura deterministica; riusa il flattener JSON di `trace`. Esclusi Presigned URL, CSV/binari ed existence oracle `403/404`. |
| `internal/executor` | Unico orchestratore di rete: risolve `verify_url` (**obbligatorio senza `Trace_B`** -> `exit 2`, salvo `--allow-unverified-auth`), Pre-Flight Gate, Worker Pool concorrente Read-Only, Lazy Cascade, Experimental Write Phase sequenziale (`MutationPair` già risolti da `align`, Control Probe `R_B`, `TD006` FK-Injection, bounded `202` polling `--async-wait`, `DELETE` foglia-a-radice), gestione budget `<90s` (`SKIPPED_BUDGET`), restituisce `oracle.RunResult`. | `internal/align`, `internal/auth`, `internal/oracle`, `internal/config` | Unico modulo autorizzato a inviare traffico HTTP live durante `check`. |
| `internal/report` | Rendering terminale ("Regola 10s" + bilancio 100%), JSON Report v1.0, **SARIF 2.1.0** (`TD001`–`TD006`, filtro `--sarif-min-severity`, `partialFingerprints` su `(method, route_template, attack_vector, actor_pair)` via stdlib `encoding/json`), PoC `curl` sanitizzati con mascheramento `CI=true`. | `internal/oracle`, `internal/config` | **NON importa `executor`:** consuma esclusivamente `oracle.RunResult`. Zero segreti/body grezzi in SARIF o log CI. |
| `cmd/tenantdiff` | Entrypoint CLI (`record`, `import-har`, `check`, `baseline`, `version`), preset (`pr-gate`, `nightly-deep`), budget context globale, risoluzione exit code (`1 > 2 > 0`). | Tutti i moduli `internal/*` | Solo wiring CLI. |

---

## 2. Diagramma A: Architettura Componenti e Data Flow End-to-End

```mermaid
flowchart TD
    subgraph Acquisizione["Fase 1: Acquisizione Modulare Disaccoppiata (v0.1)"]
        Proxy["Reverse Proxy HTTP Passivo (127.0.0.1, zero MITM HTTPS)"]
        InProc["Test In-Process (DB committato e Check-Before-Teardown)"]
        Proxy -->|"Redazione streaming in RAM"| TraceA["trace_a.jsonl (obbligatorio)"]
        Proxy -->|"Redazione streaming in RAM"| TraceB["trace_b.jsonl (opzionale Giorno 1)"]
        InProc -->|"Emissione minima 5-6 campi"| TraceA
        InProc -->|"Emissione minima 5-6 campi"| TraceB
    end

    subgraph ConfigCreds["Configurazione e Credenziali (Zero Segreti su Disco)"]
        YAML["tenantdiff.yaml e Baseline JSON"]
        EnvAuth["Variabili Env Statiche e Comando Pre-Run acquire"]
    end

    subgraph CoreEngine["Binario Go Stateless: tenantdiff check"]
        Parser["internal/trace: Parser, Flattener UseNumber e Secret-Tripwire"]
        Aligner["internal/align: Aligner Deterministico, MutationPair e Guardia Filter-API"]
        AuthMgr["internal/auth: Cookie Statici in RAM (Jar nil) e Circuit Breaker"]
        Exec["internal/executor: Pre-Flight, Lazy Cascade, Write Phase"]
        Oracle["internal/oracle: Oracolo Precision-First JSON-Only (C1-C4) e RunResult"]
        Rep["internal/report: Terminale, JSON Report, SARIF 2.1.0"]
    end

    TargetAPI["Target API Live (DialTarget TCP con req.Host VirtualHost)"]

    TraceA --> Parser
    TraceB --> Parser
    YAML --> Parser
    YAML --> Aligner
    YAML --> AuthMgr
    EnvAuth --> AuthMgr
    Parser -->|"Modelli sanitizzati"| Aligner

    Aligner -->|"ProbePlan K=1 e MutationPair"| Exec
    AuthMgr -->|"Trasporto stateless (Set-Cookie ignorato)"| Exec
    Exec <-->|"Pre-Flight A1, Read Probes, Control R_B, Write e Read-Back"| TargetAPI
    Exec -->|"Risposte normalizzate A1, B_own, B_on_A, Anon"| Oracle
    Aligner -->|"V_shared e Dizionario Canary"| Oracle
    Oracle -->|"oracle.RunResult (verdetti e integrita')"| Rep

    Rep --> OutSARIF["SARIF 2.1.0 (partialFingerprints su endpoint+vettore+attori)"]
    Rep --> OutJSON["JSON Report v1.0 e Terminale (Bilancio 100%)"]
    Rep --> ExitCode["Exit Code Deterministico (precedenza 1, 2, 0)"]
```

---

## 3. Diagramma B: Macchina a Stati del Runner (`tenantdiff check`)

```mermaid
stateDiagram-v2
    [*] --> Init

    state "Init: Config YAML, Baseline, Preset e Safety Guard Mutazioni" as Init
    state "ParseAndTripwire: Lettura trace.jsonl, Filtro Non-JSON e Secret-Tripwire" as ParseAndTripwire
    state "AlignAndPlan: Twin-Trace o A-Only, K=1 e Guardia Filter-API" as AlignAndPlan
    state "PreFlightGate: Auth acquire Pre-Run, verify_url Obbligatorio (no Trace_B) e A!=B" as PreFlightGate
    state "ReadOnlyLazyCascade: Worker Pool, A1 Liveness, Canary Audit e Sonde Read" as ReadOnlyLazyCascade
    state "SelfMutationControlRB: Verifica PATCH/PUT su R_B (anti-CSRF/schema FN)" as SelfMutationControlRB
    state "ExperimentalWritePhase: PUT/PATCH Seriali (no restore R_A) poi DELETE Foglia-Radice" as ExperimentalWritePhase
    state "ReportAndExit: Bilancio 100%, Output Sanitizzati e Exit 1 > 2 > 0" as ReportAndExit

    Init --> ParseAndTripwire : Config valida (mutazioni bloccate se target remoto senza ephemeral o senza Trace_B)
    Init --> ReportAndExit : Errore config o guardia sicurezza (exit 2)

    ParseAndTripwire --> AlignAndPlan : Schema v1.0 valido e zero segreti raw in CI
    ParseAndTripwire --> ReportAndExit : Secret-Tripwire o schema invalido (exit 2)

    AlignAndPlan --> PreFlightGate : Almeno 1 route candidabile e ancora valida (Canary oppure Trace_B)
    AlignAndPlan --> ReportAndExit : 0 route candidabili oppure assenti SIA Canary SIA Trace_B (exit 2)

    PreFlightGate --> ReadOnlyLazyCascade : Auth A/B vive (verify_url ok senza Trace_B) e A!=B confermato
    PreFlightGate --> ReportAndExit : acquire fallito, verify_url mancante/fallito senza Trace_B o A==B (exit 2)

    ReadOnlyLazyCascade --> SelfMutationControlRB : Flag --allow-mutations attivo, Trace_B presente e budget residuo
    ReadOnlyLazyCascade --> ReportAndExit : Modalita' read-only default, budget scaduto oppure Auth Circuit Breaker
    SelfMutationControlRB --> ExperimentalWritePhase : Almeno 1 control probe R_B validato 2xx
    SelfMutationControlRB --> ReportAndExit : Controllo R_B fallito su tutte le mutazioni (INCONCLUSIVE / exit 2)

    ExperimentalWritePhase --> ReportAndExit : Write Phase completata, budget scaduto o Auth Circuit Breaker

    ReportAndExit --> [*]
```

---

## 4. Diagramma C: Concorrenza, Auth Circuit Breaker, Budget `<90s` e Precedenza Exit Code

```mermaid
flowchart TD
    Start["Avvio Fase Esecuzione"] --> Profile{"Profilo attivo?"}

    Profile -->|"pr-gate (default)"| PRCfg["Budget 90s runtime CLI, K=1 canary-aware, Worker Pool 8, Short-Circuit su CONFIRMED"]
    Profile -->|"nightly-deep"| NightCfg["Budget esteso (900s), K=N fisso, Worker Pool 4-8, Mutazioni Opt-In"]

    PRCfg --> Dispatch["Scheduler Route con Context Timeout Globale"]
    NightCfg --> Dispatch

    Dispatch --> BudgetCheck{"Budget temporale residuo?"}
    BudgetCheck -->|"No"| MarkSkip["Marca rotte residue SKIPPED_BUDGET e ferma nuovi dispatch"]
    BudgetCheck -->|"Si'"| RunA1["Call 1: Owner Liveness P_A1 sulla risorsa target"]

    RunA1 -->|"A1 non 2xx o vuoto"| MarkDead["Verdetto INCONCLUSIVE (DEAD_RESOURCE_A1), 0 sonde B"]
    RunA1 -->|"A1 vivo"| ProbeB["Sonda attore B o Anon (Read parallelo / Write seriale per risorsa)"]

    ProbeB --> RespCheck{"Risposta 401, 302 login o HTML inatteso?"}
    RespCheck -->|"No"| EvalOracle["Oracolo Precision-First (CONFIRMED / PASS / SUSPECTED / INCONCLUSIVE)"]
    RespCheck -->|"Si'"| VerifyLock["Singolo Self-Healthcheck serializzato su verify_url (cooldown 5s)"]

    VerifyLock --> HealthOK{"Self-Healthcheck risponde 2xx coerente?"}
    HealthOK -->|"Si' (sessione viva)"| LegitDeny["401 era deny AuthZ dell'endpoint -> PASS"]
    HealthOK -->|"No (sessione scaduta o Set-Cookie ignorato)"| TripCB["AUTH CIRCUIT BREAKER: stato terminale AUTH_BROKEN (no refresh v0.1)"]

    TripCB --> CancelActor["Annulla sonde residue dell'attore come INCONCLUSIVE e imposta health_error"]

    MarkSkip --> FinalAudit["Canary Audit Post-A1 e Calcolo unverified_ratio"]
    MarkDead --> FinalAudit
    EvalOracle --> FinalAudit
    LegitDeny --> FinalAudit
    CancelActor --> FinalAudit

    FinalAudit --> E1{"confirmed_count >= 1?"}
    E1 -->|"Si'"| Exit1["EXIT 1 (Vince sempre su shutdown race; imposta degraded=true se anche errori salute)"]
    E1 -->|"No"| E2{"Pre-Flight/Tripwire/AUTH_BROKEN/CanaryAudit oppure E_eval=0 oppure unverified_ratio > 20%?"}
    E2 -->|"Si'"| Exit2["EXIT 2 (Run non affidabile: errore auth, teardown o copertura)"]
    E2 -->|"No"| Exit0["EXIT 0 (Gate superato; eventuali SUSPECTED come warning)"]
```

---

## 5. Ordine Rigido delle Fasi e Degradazione Senza `Trace_B`

### 5.1 Sequenza Deterministica delle Fasi Operative
1. **Fase 0: Validazione & Pre-Flight:** parsing configurazione, Secret-Tripwire, esecuzione pre-run `acquire` (o lettura `auth.env`) con assemblaggio header `Cookie` statico (`Client.Jar = nil`), controllo guardia sicurezza `--allow-mutations` (`localhost`/`ephemeral: true` + `Trace_B` presente), check **`verify_url` obbligatorio senza `Trace_B`** (`exit 2` se mancante, salvo `--allow-unverified-auth`), verifica `Identity(A) != Identity(B)`.
2. **Fase 1: Read-Only Lazy Cascade (Worker Pool parallelo):** tutte le richieste `GET` su rotte JSON eleggibili completano prima di qualsiasi scrittura, garantendo che nessuna mutazione sporchi `V_shared` o `A1`.
3. **Fase 2: Canary Audit Post-`A1`:** verifica sulle risposte vive `A1` raccolte. Scatta `exit 2` se `declared_canaries >= 1` con `0` match in `A1`, oppure se `declared_canaries == 0` e `Trace_B` è assente. Se `declared_canaries >= 2` e parte di essi manca, emette warning `missing_canaries[]`.
4. **Fase 3: Self-Mutation Control Probe su `R_B` (solo se `--allow-mutations`):** prima di toccare `R_A`, esegue una mutazione `PATCH`/`PUT` benigna (mai `DELETE`) come B su una propria risorsa effimera `R_B` per provare che CSRF, sessione e schema mutativo funzionano, distinguendo `401`/`403` CSRF (`INCONCLUSIVE`) da `400`/`422` schema (`UNVERIFIABLE` su quel campo -> prova altra `R_B`).
5. **Fase 4: Write Phase (`PUT`/`PATCH` seriali su `R_A`):** eseguita in ordine sequenziale per singola risorsa `R_A` con `S_before`, `ETag`/`If-Match` fresco e `S_after` Read-Back (**senza Best-Effort Restore su `R_A` in v0.1**: l'ambiente deve essere effimero e resettato dal chiamante).
6. **Fase 5: `DELETE` Phase (foglia-a-radice su `R_A`):** eseguita rigorosamente per ultima in ordine decrescente di profondità di path per evitare `404` a cascata sui figli, verificando `S_before` vs `S_after` completo (hard-delete e soft-delete `200 OK`).

### 5.2 Regole Rigide al Giorno 1 Senza `Trace_B` (Gate 3)
- **Read-Only (`pr-gate`):** operativo tramite `Trace_A` + `Canary Contract`. Tutte le rotte entrano in **Corsia 3 (A-Only)**; le rotte `2xx` prive di canary degradano a `SUSPECTED` (`exit 0`).
- **`verify_url` obbligatorio:** senza `Trace_B`, ogni attore autenticato deve dichiarare `verify_url` in `tenantdiff.yaml` affinché il Pre-Flight e l'Auth Circuit Breaker possano verificare `B` e `Identity(A) != Identity(B)`. Se manca -> **`exit 2` immediato**, salvo opt-in esplicito con flag `--allow-unverified-auth`.
- **Hybrid-Swap senza `Trace_B`:** attivo **esclusivamente** se `tenant_context` è dichiarato esplicitamente in `tenantdiff.yaml`.
- **`--allow-mutations` senza `Trace_B`:** **rifiutato all'avvio con `exit 2`**, perché manca `R_B` per il *Self-Mutation Control Probe* anti-falso-negativo CSRF.

### 5.3 Tabella Esplicita dei Compromessi (`v0.1` vs `v0.2+`)

| Scelta Architetturale v0.1 | Cosa Sacrificava in v0.1 | Stato in `v0.2.0` e oltre |
| :--- | :--- | :--- |
| Unico producer nativo (Reverse Proxy localhost) + spec `trace.jsonl` | Nessuna importazione diretta file HAR browser | **Implementato in `v0.2.0`:** `tenantdiff import-har` (`internal/har`) |
| Auth `env` + `acquire` pre-run, cookie statici (`Jar = nil`) | Richiedeva `token_ttl >= max_run_duration` e sessioni senza rotazione cookie/CSRF | **Implementato in `v0.2.0`:** `auth.refresh` (Single-Flight Mutex) + `session_mode: cookie_jar` + CSRF |
| `--allow-mutations` limitato a Exact-URL `PUT`/`PATCH`/`DELETE`, senza `202` né FK | Esclusi `POST` sub-azioni, `202` async e ownership reassignment `TD006` | **Implementato in `v0.2.0`:** Sub-Action Parent Match, `TD006` FK-Injection, polling `--async-wait` (restore `R_A` resta delegato a snapshot effimeri) |
| Solo HTTP REST/JSON (`application/json`, `+json`) | Esclusi CSV, binari opachi, PDF, GraphQL AST, Presigned URL Hijack e existence oracle `403/404` | Deferito oltre `v0.2.0` |
| Normalizzazione deterministica ID + `route_hint` + `tenant_context` esplicito | Slug arbitrari senza `route_hint` né `tenant_context` consumano più budget; niente OpenAPI | Deferito oltre `v0.2.0` |
| Gestione basale manuale | Nessuna automazione `init`/`verify`/`prune` né filtro SARIF `confirmed` | **Implementato in `v0.2.0`:** `tenantdiff baseline init|verify|prune` + `--sarif-min-severity` |
