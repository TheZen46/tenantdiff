# 06 - Architettura ed Espansioni Engine v0.2.0

> **Stato:** Specifica tecnica operativa per `v0.2.0` (allineata ad [ADR-006](../adr/ADR-006-v02-engine-expansion.md)).

---

## 1. Pipeline HAR 1.2 -> `trace.jsonl` (`internal/har` + Secret-Tripwire)

`tenantdiff import-har` converte file HAR 1.2 (Chrome DevTools, Firefox, Playwright `recordHar`, mitmproxy) nel formato `trace.jsonl` v1.0 senza mai scrivere credenziali o asset binari su disco.

```mermaid
flowchart TD
    In["Input archive.har (HAR 1.2 JSON)"] --> Decode["Decode Entry Stream"]
    Decode --> HostFilter{"Host matcha --target-host?"}
    HostFilter -- "No" --> SkipHost["Contatore SkippedExternalHost"]
    HostFilter -- "Si'" --> NoiseFilter{"Statico / Auth / Preflight / Non-2xx?"}
    NoiseFilter -- "Si'" --> SkipNoise["Contatore SkippedStatic / Method / Non2xx"]
    NoiseFilter -- "No" --> ActorMap["Mappa Attore (ActorHeader -> ActorHostMap -> DefaultActor)"]
    ActorMap --> BodyDecode{"response.content encoding=base64?"}
    BodyDecode -- "MIME binario" --> SkipBin["Contatore SkippedBinary"]
    BodyDecode -- "JSON / Testo" --> DecodeB64["Base64 Decode selettivo in RAM"]
    BodyDecode -- "Testo JSON" --> Redact["Redazione preventiva: RedactRawURL + RedactHeaders + RedactJSONBody + MatchSecretPattern"]
    DecodeB64 --> Redact
    Redact --> Cap{"Body > 256 KiB?"}
    Cap -- "Si'" --> Trunc["truncated=true, body=null"]
    Cap -- "No" --> Write["Scrivi riga trace.jsonl (permessi 0600)"]
    Trunc --> Write
    Write --> Tripwire["Invariante: 0 hit con trace.ParseFile(StrictSecrets=true)"]
```

---

## 2. Single-Flight Mutex + Epoch Versioning (`internal/auth` v0.2)

Quando `N` worker concorrenti colpiscono contemporaneamente una sessione scaduta sullo stesso `epoch`, il `SessionManager` serializza un solo comando `auth.refresh` evitando errori *OAuth Refresh Token Reuse Detection*.

```mermaid
stateDiagram-v2
    [*] --> Ready: "Credenziali risolte (epoch = 0)"
    Ready --> CheckResp: "Apply(epoch) + HTTP Do + ObserveResponse"
    CheckResp --> Ready: "2xx / 403 / 404 non-auth"
    CheckResp --> AuthFailure: "401 o Login Redirect o HTML Wall"
    AuthFailure --> TripBreaker: "auth.refresh assente o max_refreshes raggiunto"
    AuthFailure --> AcquireLock: "RefreshIfNeeded(actor, failedEpoch)"
    AcquireLock --> EpochAdvanced: "state.epoch > failedEpoch (altro worker ha gia' rinnovato)"
    EpochAdvanced --> RetryOnce: "Riprova 1 volta con credenziali del nuovo epoch"
    AcquireLock --> WaitLeader: "state.refreshing == true"
    WaitLeader --> RetryOnce: "refreshDone chiuso con successo"
    WaitLeader --> TripBreaker: "refreshDone chiuso con errore"
    AcquireLock --> RunRefresh: "Worker Leader (refreshing = true)"
    RunRefresh --> AdvanceEpoch: "Refresh OK: epoch++, refreshCount++, aggiorna headers/cookie/CSRF"
    RunRefresh --> TripBreaker: "Refresh fallito -> AUTH_BROKEN (exit 2)"
    AdvanceEpoch --> RetryOnce
    RetryOnce --> Ready: "Esito OK su epoch+1"
    RetryOnce --> TripBreaker: "Ancora 401 su epoch+1 -> AUTH_BROKEN (exit 2)"
```

- **Isolamento Cookie & CSRF (`session_mode: cookie_jar`):** `http.Client.Jar` resta **sempre `nil`**. Il `SessionManager` mantiene una mappa cookie separata per ogni `actorID`, aggiorna i cookie su `ObserveResponse` (gestendo `MaxAge < 0`) e propaga automaticamente `auth.csrf.header_name` dal cookie `auth.csrf.cookie_name`.

---

## 3. Motore Write-Side v0.2: `TD006` FK-Injection, Sub-Action Match e Polling `202`

```mermaid
flowchart TD
    Mut["Mutazione Paired (PUT/PATCH/POST sub-action) in --allow-mutations"] --> SubCheck{"Sub-azione statica su risorsa ID? (/items/42/archive)"}
    SubCheck -- "Si'" --> ParentGet["Accoppia a GET parent (/items/42) con guardia query"]
    SubCheck -- "No" --> ExactGet["Accoppia a GET exact-URL"]
    ParentGet --> Causal["Fase C4 Standard (TD005 / TD004 / TD003) su R_A"]
    ExactGet --> Causal
    ExactGet --> FKCheck{"Payload contiene campo FK/Owner sostituibile? (user, owner_id, org_id, fk_fields)"}
    FKCheck -- "Si'" --> ReadBefore["Leggi S_before_B e S_before_A"]
    ReadBefore --> Inject["Invia M(B -> R_B) con FK di A iniettato"]
    Inject --> Resp{"Status HTTP M(B -> R_B)"}
    Resp -- "400 / 403 / 419 / 422" --> Ctrl["Control Probe benigno su R_B (distingue PASS da INCONCLUSIVE)"]
    Resp -- "202 Accepted" --> Poll["Polling bounded con backoff su S_after (--async-wait, max 3 tentativi)"]
    Poll -- "Confermato entro timeout" --> CheckEvidence
    Poll -- "Ancora pendente" --> SkipAsync["SKIPPED_UNPAIRED (async-202-unconfirmed)"]
    Resp -- "2xx != 202" --> ReadAfter["Leggi S_after_B e S_after_A"]
    ReadAfter --> CheckEvidence{"Prove causali su read-back?"}
    CheckEvidence -- "FK==id_A persistito in S_after_B OR (S_before_A negato e S_after_A 2xx) OR canary A" --> ConfFK["CONFIRMED TD006 (BOLA_FK_INJECTION, CWE-639, exit 1)"]
    CheckEvidence -- "S_after invariato o ripristinato su id_B" --> PassFK["PASS (silent-ignore-fk)"]
```

### Matrice Rule ID Completa v0.2.0 (`TD001`–`TD006`)
| Rule ID | Nome | CWE | Trigger Principale | Note `v0.2` |
| :--- | :--- | :---: | :--- | :--- |
| **`TD001`** | `BOLA_READ` | `CWE-639` | Lettura cross-tenant completa | Read-Only (`C1`/`C2`) |
| **`TD002`** | `BOLA_PARTIAL_LEAK` | `CWE-200` | Leak parziale su endpoint shared/proiezione | Read-Only (`C1`/`C2`/`total_count`) |
| **`TD003`** | `BOLA_UNAUTH` | `CWE-862` | Accesso `anonymous` su rotta protetta | Read-Only o mutazione anonima |
| **`TD004`** | `BFLA_ACTION` | `CWE-863` | Esposizione same-tenant low-role o `policy.admin_only` | Read-Only (`C3`) o write cross-role |
| **`TD005`** | `BOLA_MUTATION` | `CWE-639` | Mutazione/cancellazione cross-tenant su `R_A` | Include `POST` sub-action + polling `202` |
| **`TD006`** | `BOLA_FK_INJECTION` | `CWE-639` | Reassignment owner/FK su risorsa propria `R_B` verso `A` | Causal read-back su `S_after_B`/`S_after_A` |

---

## 4. Ciclo di Vita Baseline CLI & Filtro Rumore SARIF

```mermaid
flowchart LR
    RunJSON["tenantdiff check --format json --out report.json"] --> Init["tenantdiff baseline init --from report.json --out tenantdiff.baseline.json"]
    Init --> Review["Code Review & Commit su Git (tdv1: field-sensitive)"]
    Review --> PRCheck["CI PR: check --sarif-min-severity confirmed (BASELINED = PASS non bloccante)"]
    PRCheck --> Verify["tenantdiff baseline verify --baseline ... --from new_report.json"]
    Verify --> Prune["tenantdiff baseline prune --baseline ... --from new_report.json --out ..."]
```

- **SARIF `--sarif-min-severity`:** `confirmed` (default v0.2) emette solo alert deterministici `CONFIRMED` (`level: "error"`) in SARIF `results`, eliminando warning `SUSPECTED` non confermati in GitHub Code Scanning; `--sarif-min-severity suspected` ripristina entrambi i livelli.
