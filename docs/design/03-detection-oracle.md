# 03 - Specifica Formale dell'Oracolo Differenziale e Flusso Mutazioni (v0.1)

> **Stato:** Specifica formale congelata per v0.1 (allineata a Gate 3 / Fase 4 / `ADR-001` e `ADR-003`, regime ZERO CODE).
> **Esclusioni v0.1 -> v0.2+:** CSV/binari opachi (v0.1 è JSON-only), Joint Prefix-Trie Jaccard `0.70`, Auto-Discovery Hybrid-Swap `O(L)`, cap paginazione 2 pagine, existence oracle `403/404`, Best-Effort Restore su `R_A`, Presigned URL Hijack, GraphQL AST, Sub-Action Parent Match, `POST` FK-injection, async `202` polling.

---

## 1. Allineamento Non-Posizionale, Deduplicazione e Hybrid-Swap

### 1.1 Canonicalizzazione e Induzione Deterministica Route Template (`Trace_A` <-> `Trace_B`)
Ogni evento `2xx` JSON valido di `trace.jsonl` (`application/json` o `*+json`) è normalizzato nella tupla `e = (method, host, path_tokens, query_raw_ordered, QuerySemKeys, route_hint, req_body, status, resp_body)`.

1. **Precedenza `route_hint`:** se `e.route_hint` è valorizzato, il template `T(e)` coincide direttamente con `(method, host, route_hint, QuerySemKeys)`.
   - `QuerySemKeys(e)` = insieme dei nomi dei parametri query **esclusi** i parametri puramente di paginazione/ordinamento/cache-busting (`page`, `per_page`, `limit`, `offset`, `cursor`, `after`, `before`, `sort`, `order`, `_`, `ts`) `[ASSUNZIONE NON VERIFICATA: la denylist query può collidere con nomi dominio omonimi es. order come ID ordine]`.
2. **Normalizzazione deterministica ID + Exact-First Literal Intersection (senza Trie Jaccard in v0.1):**
   - In presenza di `Trace_B`, le coppie `(method, host, path_tokens, QuerySemKeys)` identiche e prive di pattern ID vengono bloccate per prime come rotte letterali in **Corsia 2** (`/plans`, `/me`, `/org/settings`, `/invoices`).
   - Sulle rotte prive di `route_hint`, ogni segmento che matcha pattern ID non ambigui (interi positivi, UUIDv4/v7, ULID, stringhe hex `>= 16` char) viene sostituito deterministicamente con `{id}` (preservando `EscapedPath` e trailing slash).
   - *Taglio Fase 4:* il Joint Prefix-Trie con `tau_shape = 0.70` è rimosso da v0.1 -> v0.2+. *Cosa sacrifica:* slug alfanumerici arbitrari (`/orgs/acme`) senza `route_hint` né `tenant_context` non collassano automaticamente in un unico template e consumano più budget.

### 1.2 Deduplicazione Stretta `K = 1` Canary-Aware (`pr-gate`) vs `K = N` (`nightly-deep`)
- **Selezione `K = 1` (`pr-gate`) vs `K = N` fisso (`nightly-deep`):** per ogni template `T` in `Trace_A`, la scelta dell'istanza rappresentativa `R_A` massimizza in ordine: (1) numero di `Canary_A_private` presenti in `res_body` registrato; (2) disponibilità di match `R_B` non vuoto in `Trace_B`; (3) presenza di mutazione exact-URL accoppiata in `Trace_A`; (4) densità informativa delle foglie JSON.
- *Taglio Fase 4:* rimosso il cap intelligente a `2` rappresentanti per varianti di paginazione -> `pr-gate` usa rigorosamente `K = 1` per template.

### 1.3 Le 3 Corsie e Regole Rigide Senza `Trace_B` (Gate 3)

| Corsia | Ingresso | Sonde Attive | Regole `CONFIRMED` Abilitate |
| :--- | :--- | :--- | :--- |
| **Corsia 1 (Twin-Matched)** | `Trace_B` presente; template parametrizzato con `R_A != R_B`. | `P_A1`, `P_B_cross`, `P_Anon`, Hybrid-Swap `O(1)` da `tenant_context` (+ lazy `P_Neg`, `P_B_own`, `P_A2`), `P_LowRole_A`. | `C1`, `C2`, `C3`, `C4`. |
| **Corsia 2 (Shared/Alias Literal)** | `Trace_B` presente; path letterale identico (`/me`, `/plans`, `/invoices`). | `P_A1` vs `P_B_own` sullo stesso path + `P_Anon` + eventuali swap `Host`/`X-Tenant-ID`/query di `tenant_context`. | `C1`, `C2` (su `P_Anon` o spoofing context/header quando `P_A1 != P_B_own`), `C3`, `C4`. |
| **Corsia 3 (A-Only / BFLA / Giorno 1)** | Template presente solo in `Trace_A`, **oppure `Trace_B` assente**. | `P_A1`, `P_B_cross` / `P_LowRole_A`, `P_Anon` (+ lazy `P_Neg`, `P_A2`). `P_B_own = ⊥`. | **Solo `C1` (Canary) e `C3` (`admin_only` esplicito). `C2` DISABILITATA** (overlap senza canary -> `SUSPECTED`). `C4` bloccata all'avvio se `Trace_B` assente (`exit 2`). |

**Vincoli rigidi quando `Trace_B` è assente (Gate 3):**
1. **`verify_url` obbligatorio (`exit 2` se mancante, salvo `--allow-unverified-auth`):** garantisce verifica reale della sessione B e `Identity(A) != Identity(B)` nel Pre-Flight.
2. **`--allow-mutations` -> `exit 2` immediato:** impossibile eseguire il *Self-Mutation Control Probe* su `R_B`.
3. **Hybrid-Swap:** attivo **esclusivamente** se `tenant_context` è dichiarato esplicitamente in `tenantdiff.yaml`.

### 1.4 Hybrid-Swap Deterministico `O(1)` via `tenant_context`
- In v0.1 (tagliata in Fase 4 l'auto-discovery `O(L)`), l'Hybrid-Swap è generato **unicamente** quando `tenant_context` è dichiarato in `tenantdiff.yaml` (header `Host`, `X-Tenant-ID`, query key o slot path di tenant): produce esattamente `1` probe `O(1)` sostituendo gli identificatori/contesti di `tenant_a` con quelli di `tenant_b` e mantenendo intatto lo slot risorsa foglia di A.

---

## 2. Insiemi Differenziali Formali e Filtri Pre-Semantici (JSON-Only)

Sia `F(R)` l'insieme normalizzato delle triple `(p, t, v)` della risposta JSON `R` (estratta con `UseNumber()` e indici array collassati in `[*]`), e `Val(R) = { v | ∃ (p, t, v) ∈ F(R) }`.

1. **Maschera Volatilità (`Path_vol`, `V_vol`):** calcolata (su escalation) tra `P_A1` e `P_A2` ravvicinate su `R_A`:
   `Path_vol = { p | valore o tipo di p cambia tra P_A1 e P_A2, oppure p presente in una sola delle due }`.
   Proiezione stabile: `S(R) = { (p, t, v) ∈ F(R) | p ∉ Path_vol }`.
2. **Metadati Condivisi (`V_shared_envelope`, `V_shared_item`):** definiti **solo** con `P_B_own` vivo `2xx`:
   - `V_shared_envelope = S_env(P_A1) ∩ S_env(P_B_own)` (path fuori da `[*]`).
   - `V_shared_item = S_item(P_A1) ∩ S_item(P_B_own)` **se e solo se `card(P_B_own) >= 1`**, altrimenti **`⊥`**. Se `S_item(P_A1) ≠ ∅` e `V_shared_item = ⊥`, `C2` è sospesa sui campi dentro `[*]` (previene FP quando la lista di B è vuota).
3. **Sottrazione Eco Parametri (`Input_Tokens`):** ogni token letterale (e variante URL-decoded) presente in path, query, header custom e foglie body della richiesta inviata dal probe è escluso dai valori probatori di `V_excl_A_strong` (neutralizza eco di ID sequenziali tipo `INV-001` in Hybrid-Swap).
4. **Dati Esclusivi di A (`V_excl_A_strong` vs `V_excl_A_weak`):**
   Esclusi `V_shared`, `S(P_Neg)`, `Input_Tokens` e i path di paginazione (`Path_pag`: `total`, `total_count`, `page`, `limit`, `per_page`, `next_cursor`, `has_more` `[ASSUNZIONE NON VERIFICATA]`):
   - **`V_excl_A_strong`:** valori in `Canary_A_private`, OPPURE valori `HighEntropy(v)` assenti da `Val(Trace_B)` (esclude `bool`, `null`, interi piccoli, stringhe corte/enum e timestamp generici `[ASSUNZIONE NON VERIFICATA: calibrazione soglia entropia su API reali]`).
   - **`V_excl_A_weak`:** valori residui a bassa entropia (promuove al massimo a `SUSPECTED`).
5. **Ownership di Tenant B (`OWN_RESOURCE_COLLISION`):** vero se e solo se **tutte e tre** valgono:
   `(1) Val(R_probe) ∩ (Canary_B ∪ V_excl_B_strong) ≠ ∅` **E** `(2) Val(R_probe) ∩ Canary_A_private = ∅` **E** `(3) Val(R_probe) ∩ Val(V_excl_A_strong) = ∅`.

### Filtri Pre-Semantici Stadio 1 (Scope Esatto v0.1)
- **Redirect Login (`301`/`302`/`303`/`307`/`308`):** `CheckRedirect` bloccato (`http.ErrUseLastResponse`); redirect verso path/host auth o degradazione `JSON -> HTML` con form login -> `AUTH_WALL` (`PASS` se sessione B sana).
- **Soft-Error `200 OK` (`P_Neg`):** invocata **esclusivamente** su risposte `2xx` ambigue (mai su `403`, tagliato l'existence oracle `403/404` in Fase 4); invia ID inesistente `R_NONEXISTENT` formato-compatibile; se `S(R_probe) == S(P_Neg)` senza canary di A -> `SOFT_DENY` (`PASS`).
- **Paginazione Vuota:** `card(P_A1) >= 1`, `card(R_probe) == 0` e nessun canary/dato forte di A -> `SCOPED_EMPTY` (`PASS`; eventuale `total_count` non-zero identico ad A -> solo `SUSPECTED`).
- **Non-JSON (`SKIPPED_POLICY`):** qualsiasi payload non-JSON (CSV, PDF, immagini, binari opachi, HTML) viene escluso in v0.1 e registrato come `SKIPPED_POLICY (non-json-payload)` (nessun parser CSV o hash-diff binario in v0.1).
- **Fuori Scope `CONFIRMED` v0.1 (rinviati a v0.2+):** Presigned URL Hijack e GraphQL AST / partial resolution.

---

## 3. Tabella di Verità Completa e Precedenza Exit Code (`1 > 2 > 0`)

### 3.1 Regole Deterministiche `C1`–`C4` per `CONFIRMED` (`exit 1`)
*(Precondizione comune: `P_A1` vivo `2xx` JSON informativo, non scartato da `AUTH_WALL`, `SOFT_DENY`, `SCOPED_EMPTY` o `OWN_RESOURCE_COLLISION`)*:
- **`C1` (Canary Hit):** match di almeno 1 valore `c ∈ Canary_A_private` (o `Canary_A_admin` su `LowRole_A`) presente in `Val(P_A1)` e `Val(R_probe)`, escluso da `Input_Tokens`. Vale su `B_cross`, `Anon` (*Unauthenticated BOLA*), `LowRole_A` (*BFLA*) e Hybrid-Swap.
- **`C2` (Twin-Verified Exclusive Transfer: Solo con `Trace_B`):** `P_B_own` vivo `2xx` (e `card(P_B_own) >= 1` su collezioni) + `S(R_probe) ≠ S(P_B_own)` + `¬OWN_RESOURCE_COLLISION` + almeno `1` ID opaco globale esclusivo di A oppure `>= 2` campi eterogenei in `V_excl_A_strong` `[ASSUNZIONE NON VERIFICATA]`. Attiva su `B_cross` e `Anon`.
- **`C3` (Declared `admin_only` BFLA):** rotta in `policy.admin_only` che restituisce a `LowRole_A` (o `Anon`) payload JSON `2xx` non vuoto coerente con `P_A1` e diverso da `P_Neg`/`AUTH_WALL`.
- **`C4` (Causal Write-Back: Solo `--allow-mutations` `experimental`):** `S_before` vivo -> mutazione B -> `S_after` letto da Owner A mostra il `write_canary`/`Req_B.body` nel campo target (`PUT`/`PATCH`) oppure transizione `404`/`410`/soft-delete `200 OK` (`DELETE`).

### 3.2 Tabella di Verità Completa degli Stati

| Stato | Categoria | Condizione Deterministica | Impatto `unverified_ratio` & Exit Code |
| :--- | :---: | :--- | :--- |
| **`CONFIRMED`** | `E_eval` | Almeno una regola **`C1`, `C2`, `C3`, `C4`** soddisfatta (e non in baseline valida). | Nel denominatore `E_eval`; forza **`exit 1`** (priorità massima). |
| **`SUSPECTED`** | `E_eval` | `P_A1` vivo, nessuna `C1`–`C4`, ma overlap in `Corsia 3` senza canary (`Trace_B` o `card(B_own)==0` mancante), solo `V_excl_A_weak`, `total_count` metadata leak, oppure `202 Accepted` su mutazione. | Nel denominatore `E_eval`; non bloccante (`exit 0` se 0 `CONFIRMED`). |
| **`PASS`** | `E_eval` | `P_A1` vivo + Auth Health integra + uno tra: Deny `401`/`403`/`404`/`410` (con controllo `R_B` su mutazioni), `AUTH_WALL`, `SOFT_DENY`, `SCOPED_EMPTY`, `OWN_RESOURCE_COLLISION`, `P_A1 == P_B_own` condiviso, o write `200`/`204` con `S_after == S_before`. | Nel denominatore `E_eval`; contribuisce a `exit 0`. |
| **`BASELINED`** | `E_eval` | Finding `CONFIRMED` o `SUSPECTED` il cui `fingerprint` `tdv1:` matcha una entry in `tenantdiff.baseline.json`. | Nel denominatore `E_eval`; non bloccante (`exit 0`). |
| **`INCONCLUSIVE`** | Non valutato | `P_A1` morto (`404`/`410`/`401`/`403`/`5xx`/HTML wall/body vuoto `""`); `429`/5xx/timeout; volatilità totale `A1 vs A2`; fallimento `R_B` per CSRF/`400`/`422`; `412`/`409` non risolvibile; `AUTH_BROKEN` mid-run. | **Mai `PASS`!** Al numeratore di `unverified_ratio` -> `exit 2` se `> 20%`. |
| **`SKIPPED_BUDGET`** | Non valutato | Sonda non eseguita per esaurimento budget temporale (`90s` in `pr-gate`). | Al numeratore di `unverified_ratio` -> `exit 2` se `> 20%` o `E_eval == 0`. |
| **`SKIPPED_EMPTY`** | Skip intenzionale | `P_A1` `2xx` JSON strutturalmente vuoto senza foglie dati (`[]`, `{}`, `{"data":[]}`). | **Escluso** da `unverified_ratio` (esposto nel bilancio 100%; `E_eval == 0` resta `exit 2`). |
| **`SKIPPED_UNPAIRED`** | Skip intenzionale | Fuori scope mutazioni v0.1: `read-only-profile`, `POST`, `202` orig., mutazione senza `GET` accoppiata (o fallita guardia anti-filter-API), oppure `UNVERIFIABLE_MUTATION` (solo campi write-only/no-op). | **Escluso** da `unverified_ratio` (esposto nel bilancio 100%). |
| **`SKIPPED_POLICY`** | Skip intenzionale | `policy.shared_endpoints`, rumore auth/statico, `body-truncated > 256 KiB`, `non-json-payload`. | **Escluso** da `unverified_ratio` (esposto nel bilancio 100%). |

### 3.3 Precedenza Exit Code (`exit 1 > exit 2 > exit 0`) e Metriche di Integrità
1. **`exit 1`:** `CONFIRMED >= 1` (vince sempre su qualsiasi degrado, anche su race di shutdown; report segnala `degraded: true`).
2. **`exit 2` (`CONFIRMED == 0`):** qualsiasi condizione tra: (a) errore config/schema/Secret-Tripwire/guardia `--allow-mutations` o mancanza `verify_url` senza `Trace_B` (salvo `--allow-unverified-auth`); (b) Pre-Flight Auth o Auth Circuit Breaker `AUTH_BROKEN` mid-run; (c) **Canary Audit (Correzione Gate 2 #1):** `canary_hits_in_all_A1 == 0` E `(declared_canaries >= 1 OR Trace_B == ⊥)` *(non blocca se `Trace_B` presente e `declared_canaries == 0`)*; (d) `E_eval == 0`; (e) `unverified_ratio = (INCONCLUSIVE + SKIPPED_BUDGET) / (E_eval + INCONCLUSIVE + SKIPPED_BUDGET) > 0.20`.
3. **`exit 0`:** `CONFIRMED == 0` e nessuna condizione `exit 2`.

---

## 4. Flusso Esatto `--allow-mutations` (`experimental`) con Guardia Anti-Filter-API

### 4.1 Vincoli Operativi v0.1
1. **Guardia Sicurezza & `Trace_B`:** richiede `(target loopback OR target.ephemeral: true)` **E** `Trace_B` presente (altrimenti `exit 2` immediato).
2. **Regola di Pairing `GET` con Guardia Anti-Filter-API (Gate 3, risolta interamente in `internal/align`):**
   Sia `M ∈ {PUT, PATCH, DELETE}` (status orig. `2xx != 202`) e `G = GET` in `Trace_A` (`2xx` non vuoto) con identico `Host` e `path_normalizzato` (senza trailing slash):
   - **Caso A: La richiesta di scrittura `M` NON ha query parameters:** ignora eventuali query parameters della `GET` (es. `?fields=*`, `?include=owner`), scegliendo come tie-breaker prima una `GET` priva di query, altrimenti la `GET` che restituisce più chiavi stringa leggibili in `A1` live (e `seq` più recente).
   - **Caso B: La richiesta di scrittura `M` CONTIENE query parameters** (es. PostgREST `/items?id=eq.42`): richiede **match esatto sul multiset ordinato canonicalizzato dei query parameters** fra `M` e `G`. Se nessuna `GET` soddisfa il match esatto -> **`SKIPPED_UNPAIRED`** (impedisce l'accoppiamento errato di mutazioni puntuali a endpoint collezione).
3. **Ordine & `write_canary` (senza Restore su `R_A` in v0.1):** Fase Read `GET` -> Fase Control `PATCH`/`PUT` su `R_B` effimera -> Fase `PATCH`/`PUT` seriali su `R_A` (campo stringa **leggibile in chiaro in `A1` live** con valore target type-preserving / `Req_B.body` **diverso dal valore attuale** in `S_before`; campi write-only/no-op -> `SKIPPED_UNPAIRED: UNVERIFIABLE_MUTATION`; **nessun Best-Effort Restore su `R_A` in v0.1**) -> Fase `DELETE` **foglia-a-radice** su `R_A`.
4. **Controllo `ETag`/`If-Match` & Self-Mutation Control Probe su `R_B`:** iniezione di `ETag`/versione fresca letta da `S_before`. Se `M(B -> R_A)` risponde `403`/`419`/`400`/`422`, esegue il controllo su `R_B` (`PATCH`/`PUT`, mai `DELETE`) con stesso auth/CSRF statico e stesso stile `write_canary`: `2xx` -> **`PASS`**; `403`/`419` -> **`INCONCLUSIVE (CSRF/AUTH_ERROR)`**; `400`/`422` -> prova altra `R_B` o **`INCONCLUSIVE (VALIDATION_ERROR)`**.
5. **Diff Completo `S_before` vs `S_after` per `DELETE`:** `404`/`410` -> **`CONFIRMED (C4)`**; se `S_after` è `200 OK`, confronta `S_before` vs `S_after` (al netto di `Path_vol`) rilevando transizioni deterministiche di **soft-delete** (`deleted_at`/`archived_at` `null -> non-null`, `deleted`/`is_deleted` `false -> true`, `active` `true -> false`, `status` -> `DELETED`/`ARCHIVED`) `[ASSUNZIONE NON VERIFICATA]`. Se `S_after == S_before` -> **`PASS (SILENT_IGNORE)`**.

### 4.2 Diagramma Mermaid del Flusso `--allow-mutations` (`experimental`)

```mermaid
flowchart TD
    Start["Avvio --allow-mutations (experimental)"] --> Guard{"Loopback o ephemeral:true E Trace_B presente?"}
    Guard -- "No" --> ExitGuard["Abort immediato: exit 2"]
    Guard -- "Si'" --> ReadPhase["Fase 1: Completa tutta la Read-Only Lazy Cascade"]
    ReadPhase --> PairCheck{"Pairing GET in internal/align (guardia anti-filter-API)?"}
    PairCheck -- "No" --> SkipUnpaired["Verdetto: SKIPPED_UNPAIRED"]
    PairCheck -- "Si'" --> CtrlRB["Fase 3: Self-Mutation Control Probe PATCH/PUT su R_B effimera"]
    CtrlRB --> CtrlOK{"Control Probe su R_B == 2xx?"}
    CtrlOK -- "No (401/403 CSRF o 400/422)" --> IncCtrl["Verdetto: INCONCLUSIVE (Harness/CSRF/Schema Error)"]
    CtrlOK -- "Si'" --> Order["Ordina coda: PATCH/PUT seriali su R_A, poi DELETE foglia-radice"]

    Order --> PreState["Leggi S_before vivo via GET A1 (ETag fresco + campi in chiaro)"]
    PreState --> Alive{"S_before 2xx informativo?"}
    Alive -- "No" --> IncDead["Verdetto: INCONCLUSIVE (A1 morto o Circuit Breaker)"]
    Alive -- "Si'" --> MutType{"Tipo mutazione?"}

    MutType -- "PUT / PATCH" --> CanaryCheck{"Campo stringa leggibile in S_before != target_val?"}
    CanaryCheck -- "No (write-only / no-op)" --> Unverif["SKIPPED_UNPAIRED (UNVERIFIABLE_MUTATION)"]
    CanaryCheck -- "Si'" --> SendMut["Invia M(B -> R_A) con CSRF/auth B, If-Match fresco e target_val"]

    MutType -- "DELETE" --> SendDel["Invia DELETE(B -> R_A) con CSRF/auth B e If-Match fresco"]

    SendMut --> RespCode{"Status HTTP M(B -> R_A)?"}
    SendDel --> RespCode

    RespCode -- "401 / 404 / 410" --> CBCheck{"Auth Circuit Breaker sano?"}
    CBCheck -- "Scattato" --> ExitAuth["Abort: exit 2 (AUTH_BROKEN)"]
    CBCheck -- "Sano" --> PassDeny["Verdetto: PASS (Negazione confermata)"]

    RespCode -- "403 / 419 / 400 / 422" --> ReCheckRB{"Riesegui Control Probe M(B -> R_B) su stessa rotta/stile"}
    ReCheckRB -- "2xx su R_B" --> PassAuthz["Verdetto: PASS (AuthZ reale, non CSRF/schema)"]
    ReCheckRB -- "403/419/400/422 su R_B" --> IncRB["Verdetto: INCONCLUSIVE (Errore CSRF o validazione)"]

    RespCode -- "412 / 409 / 429 / 5xx" --> IncInfra["Verdetto: INCONCLUSIVE"]
    RespCode -- "202 Accepted" --> SuspAsync["Verdetto: SUSPECTED (Async 202 non verificato in v0.1)"]

    RespCode -- "200 / 201 / 204" --> PostState["Leggi S_after via Owner A GET accoppiata"]
    PostState --> DiffCheck{"Confronto S_before vs S_after (escl. Path_vol)?"}
    DiffCheck -- "PUT/PATCH: target_val persistito" --> ConfWrite["Verdict: CONFIRMED (C4 Write, nessun restore R_A v0.1)"]
    DiffCheck -- "DELETE: 404/410 o transizione Soft-Delete" --> ConfDel["Verdict: CONFIRMED (C4 Delete)"]
    DiffCheck -- "S_after == S_before" --> PassSilent["Verdetto: PASS (Silent Ignore)"]
```

---

## 5. Estensioni Oracolo Write-Side `v0.2.0` (`TD006`, Sub-Action Parent Match e Polling `202`)

1. **`TD006` (`BOLA_FK_INJECTION`, `CWE-639`, basis `C4_CAUSAL_FK_INJECTION`):**
   - Rileva reassignment illecito di ownership / foreign-key su una risorsa di Tenant B (`M(B -> R_B)` con iniezione di `id_A`) su mutazioni `PUT`/`PATCH`/`POST` sub-action in `--allow-mutations`.
   - Risoluzione autonoma di `id_A != id_B`: in ordine da `S_before_A` live, `IdentityIDs` estratti da `verify_url` in pre-flight (`$.id`, `$.data.id`, `$.user.id`, `$.user_id`), e `tenant_context.values`. Supporta campi standard (`user`, `user_id`, `owner`, `owner_id`, `org_id`, `organization_id`, `tenant_id`, `project_id`, `account_id`) e campi custom `mutations.fk_fields`, preservando tipi stringa e numerici JSON.
   - Tre prove causali ammesse: (a) `S_after_B` (`2xx`) persiste `fkField == id_A`; (b) `S_before_A` negato (`401`/`403`/`404`/`410`/vuoto) e `S_after_A` legge ora `R_B` `2xx` con `fkField == id_A`; (c) comparsa in `S_after_B` di un canary di `source_actor`. Risposte `400`/`403`/`419`/`422` vengono distinte tramite Control Probe benigno su `R_B` (`PASS fk-injection-blocked` vs `INCONCLUSIVE HARNESS_CSRF_OR_VALIDATION_ERROR`).
2. **Sub-Action Parent Match (`internal/align` + `internal/oracle`):**
   - Accoppia `POST`/`PUT`/`PATCH`/`DELETE` sul pattern `<parent_id>/<action_statica>` (es. `POST /api/items/42/archive`) al `GET <parent_id>` più ricco rispettando la guardia query anti-filter-API (`POST` su collezioni resta esclusa).
   - Prima della mutazione esegue doppio `GET` su `R_A` per mascherare i campi volatili dinamici, integrando la lista `volatileMutationKeys` (`updated_at`, `request_id`, `nonce`, ecc.) prima di promuovere a `CONFIRMED`.
3. **Bounded `202 Accepted` Async Polling (`--async-wait`, default `2s`):**
   - Fino a `3` poll con backoff esponenziale (`100ms`, `200ms`, `400ms` entro `--async-wait`). Se uno stato causale emerge entro la finestra -> `CONFIRMED` immediato; a budget esaurito senza effetto osservabile -> `SKIPPED_UNPAIRED (async-202-unconfirmed)` escluso da `unverified_ratio`.
