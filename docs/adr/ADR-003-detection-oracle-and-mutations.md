# ADR-003: Oracolo Differenziale Precision-First, Gestione `INCONCLUSIVE`/`exit 2` e Mutazioni GET-Paired

## Stato
Approvato (Gate 2 / Gate 3 / Fase 4: congelato per v0.1 con tagli finali anti-bloat).

## Contesto
In una pipeline CI che blocca le Pull Request (`pr-gate`), un tasso di falsi positivi superiore all'1-2% porta il team a disabilitare il tool entro la prima settimana `[ASSUNZIONE NON VERIFICATA]`. Allo stesso tempo, rispondere `exit 0` quando le risorse di Tenant A sono già state cancellate dal teardown (`404`), quando i canary sono spariti dai seed, o quando un middleware CSRF respinge le sonde con `403` produce un falso verde silenzioso (*security theater*). Inoltre, le regole di pairing delle mutazioni `GET`-paired devono evitare falsi accoppiamenti su API filter-based (es. PostgREST) senza perdere copertura sulle API con query di proiezione (`?fields=*`).

## Decisione
1. **Perimetro di formato v0.1 (JSON-only) e Tassonomia canonica chiusa:**
   - v0.1 analizza esclusivamente payload REST JSON (`application/json` e `+json`). Tutti i payload non-JSON (CSV, PDF, binari opachi, HTML statici) vengono scartati esplicitamente come `SKIPPED_POLICY (non-json-payload)`.
   - *Valutati (`E_eval`):* `CONFIRMED`, `SUSPECTED`, `PASS`, `BASELINED`.
   - *Non valutati o saltati:* `INCONCLUSIVE`, `SKIPPED_BUDGET`, `SKIPPED_UNPAIRED`, `SKIPPED_POLICY`.
2. **Oracolo Precision-First a Cascata Lazy Escalation (Read-Side):**
   - Sequenza per rotta deduplicata: `P_A1` (Liveness Gate obbligatorio: `404`/`410`/vuoto -> `INCONCLUSIVE`, mai `PASS`) -> `P_B_cross` -> **`P_Anon`** (eseguita su tutte le rotte vive per catturare *Unauthenticated BOLA*; **scartata** l'euristica ingenua "Anon `200` => pubblico") -> escalation condizionale `P_Neg` (invocata **solo** su risposte `2xx` ambigue per filtrare `SOFT_DENY`, mai su `403`) -> `P_B_own` -> `P_A2` (`V_vol`).
   - Calcolo insiemistico su proiezioni stabili (`Path_vol` esclusi): `V_shared_envelope` e `V_shared_item` (calcolabile **solo se `card(P_B_own) >= 1`**, altrimenti `⊥`), esclusione `Input_Tokens` (anti-FP su ID sequenziali in Hybrid-Swap), e prova positiva di `OWN_RESOURCE_COLLISION` (marker di B presenti + zero canary/dati forti di A).
   - **Promozione a `CONFIRMED` (`exit 1`) solo tramite 4 regole deterministiche (`C1`–`C4`):**
     - `C1`: match `Canary_A_private` (o `Canary_A_admin`) in `P_A1` e nella risposta non autorizzata, non presente in `Input_Tokens`.
     - `C2`: trasferimento esclusivo Twin-Verified (`P_B_own` vivo con `card >= 1` su collezioni, `¬OWN_RESOURCE_COLLISION`, intersezione su `V_excl_A_strong`: `>= 1` ID opaco globale esclusivo di A oppure `>= 2` campi eterogenei ad alta entropia `[ASSUNZIONE NON VERIFICATA]`). Disabilitata quando `Trace_B` manca o `V_shared_item = ⊥`.
     - `C3`: rotta dichiarata esplicitamente `policy.admin_only` con risposta `2xx` strutturalmente coerente con `P_A1` su ruolo inferiore o anonimo.
     - `C4`: conferma causale Write-Back su mutazione (`write_canary` o `Req_B.body` osservato in `S_after`, oppure hard/soft-delete osservato in `S_after`).
   - **Taglio Presigned URL Hijack (Correzione Gate 2 #2):** rimosso da v0.1 e spostato a v0.2+.
3. **Precedenza Exit Code (`1 > 2 > 0`), Ratio `20%` e Canary Audit Corretto:**
   - **`exit 1`:** `CONFIRMED >= 1` (vince sempre, anche su run parzialmente degradati, segnalando `degraded: true` nel report).
   - **`exit 2` (se `CONFIRMED == 0`):** errore config/tripwire/guardia sicurezza, mancanza `verify_url` senza `Trace_B` (salvo `--allow-unverified-auth`), Pre-Flight Auth o Auth Circuit Breaker scattato, `E_eval == 0`, oppure `unverified_ratio > 0.20` (configurabile) dove `unverified_ratio = (INCONCLUSIVE + SKIPPED_BUDGET) / (E_eval + INCONCLUSIVE + SKIPPED_BUDGET)`.
   - **Regola esatta del Canary Audit:** `exit 2` su `0` canary trovati nelle risposte `A1` scatta **esclusivamente** se `(canary_dichiarati >= 1)` (config drift) oppure `(canary_dichiarati == 0 AND Trace_B assente)` (oracolo privo di ancora). In modalità **Twin-Trace pura (`Trace_B` presente, `0` canary dichiarati)** il Canary Audit **NON blocca** il run. Se `canary_dichiarati >= 2` e almeno 1 matcha ma altri no, viene emesso un warning `missing_canaries[]` non bloccante.
   - **`exit 0`:** `CONFIRMED == 0` e nessuna condizione `exit 2` attiva.
4. **Mutazioni `--allow-mutations` (`experimental`) GET-Paired con Guardia Anti-Filter-API (Gate 3):**
   - Default `read-only` assoluto in `pr-gate`. Modalità `--allow-mutations` consentita **solo** se: (a) target loopback o `ephemeral: true`; (b) `Trace_B` presente (`exit 2` immediato se `Trace_B` assente); (c) mutazione `PUT`/`PATCH`/`DELETE` (orig. `2xx != 202`) dotata di `GET` corrispondente in `Trace_A` secondo la **regola di pairing con guardia anti-filter-API**:
     - Se la richiesta di scrittura **non** contiene query parameters: match su `(host, path_normalizzato)` senza trailing slash, ignorando le query della `GET` (es. `?fields=*`) e scegliendo prima eventuale `GET` senza query, altrimenti quella con più campi stringa leggibili in `A1` live.
     - Se la richiesta di scrittura **contiene** query parameters (es. PostgREST `/items?id=eq.42`): richiede **match esatto** su quei parametri query canonicalizzati; in assenza di match esatto -> `SKIPPED_UNPAIRED`.
   - Sequenza per risorsa rigorosamente ordinata: Fase Read-Only `GET` -> Self-Mutation Control Probe su `R_B` (`PATCH`/`PUT`, mai `DELETE`) -> `PATCH`/`PUT` seriali su `R_A` con `ETag`/`If-Match` fresco e mutazione su campo stringa leggibile in chiaro in `A1` live (`!= valore attuale`, altrimenti `SKIPPED_UNPAIRED: UNVERIFIABLE_MUTATION`; **nessun Best-Effort Restore su `R_A` in v0.1**, ambiente effimero obbligatorio) -> `DELETE` foglia-a-radice con diff completo `S_before` vs `S_after` (include soft-delete `200 OK`).

## Alternative Scartate
- **Euristica "Anon `200` => endpoint pubblico":** scartata definitivamente perché cieca agli *Unauthenticated BOLA*.
- **Pairing `GET` strict su query string anche per scritture senza query:** scartato a Gate 3 perché azzererebbe la copertura su API tipo Directus/JSON:API che leggono con `?fields=*`.
- **CSV diff, binary hash-diff, `403` vs `404` existence oracle e Best-Effort Restore su `R_A` in v0.1:** tagliati in Fase 4 per eliminare parser/euristiche fragili e chiamate extra senza reale impatto su v0.1.
- **Sub-Action Parent Match (`PATCH /orders/{id}/cancel` -> `GET /orders/{id}`) in v0.1:** rinviato a v0.2.

## Conseguenze
- **Positive:** FPR `CONFIRMED` mirato a `0%` in `pr-gate`; nessun falso `exit 0` su traccia morta, canary errati o sessione scaduta; compatibilità sia con API `?fields=*` sia con API filter-based stile PostgREST.
- **Negative:** riduzione consapevole del recall su non-JSON (CSV/PDF), su booleani/enum privi di canary, su existence oracle `403/404` e su mutazioni `POST`/async/write-only.

## Cosa Sacrifica
1. **Payload non-JSON (CSV, PDF, binari, HTML):** completamente esclusi dall'oracolo v0.1 (`SKIPPED_POLICY`), sacrificando i leak dentro export o documenti in cambio di zero dipendenze e zero parser fragili.
2. **Recall bloccante su segnali a bassa entropia senza canary:** booleani/enum esclusivi di A degradano a `SUSPECTED` (`exit 0`).
3. **Ripristino di `R_A` post-mutazione e existence oracle `403/404`:** tagliati da v0.1; `--allow-mutations` richiede ambiente effimero resettato dal chiamante.
4. **Copertura mutazioni senza `Trace_B` o con `POST`/sub-azioni:** `--allow-mutations` esige `Trace_B` e ignora `POST` FK-injection, `202` async e campi write-only in v0.1.

## Fuori Perimetro v0.1 (Rinviato a v0.2+)
- Presigned URL Hijack (S3/GCS/Azure SAS) come regola `CONFIRMED`.
- Diff su CSV, hash-diff su binari opachi e parser dedicati PDF/XLSX/DOCX.
- Existence Oracle `403` vs `404` e Best-Effort Restore automatico su `R_A`.
- Sub-Action Parent Match, `POST` blind FK-injection / owner reassignment e polling async `202 Accepted` *(implementati in `v0.2.0`, vedi Addendum sotto e [ADR-006](ADR-006-v02-engine-expansion.md))*.
- GraphQL AST / partial resolution.

---

## Addendum v0.2.0 — Estensioni Write-Side (`TD006`, Sub-Action, Polling `202`)
1. **`TD006` (`BOLA_FK_INJECTION`, `CWE-639`):** su mutazioni paired `PUT`/`PATCH`/`POST` sub-action in `--allow-mutations`, se il body o lo snapshot `S_before_B` contiene un campo FK/ownership sostituibile (`user`, `user_id`, `owner`, `owner_id`, `org_id`, `organization_id`, `tenant_id`, `project_id`, `account_id`, o `mutations.fk_fields` configurati) e viene risolto un identificatore distinto di `source_actor` (`S_before_A`, `IdentityIDs` estratti da `verify_url`, o `tenant_context.values`), `tenantdiff` invia `M(B -> R_B)` iniettando l'ID di `A` e conferma `CONFIRMED TD006 (C4_CAUSAL_FK_INJECTION)` tramite prova causale su `S_after_B`, nuovo accesso `S_after_A` su `R_B` (modello Directus `CVE-2024-6534`), oppure comparsa di canary di `A`. Su `400`/`403`/`419`/`422` applica il Self-Mutation Control Probe su `R_B`.
2. **Sub-Action Parent Match (`internal/align`):** `POST`/`PUT`/`PATCH`/`DELETE` verso `<parent_id>/<action_statica>` vengono accoppiate alla `GET <parent_id>` rispettando la guardia anti-filter-API (le `POST` su collezioni restano escluse come `unsupported-mutation-method`). I timestamp/campi volatili sono esclusi tramite doppio snapshot pre-mutazione e maschera `volatileMutationKeys`.
3. **Polling Bounded `202 Accepted` (`--async-wait`, default `2s`):** fino a 3 tentativi con backoff esponenziale entro `--async-wait` per confermare mutazioni asincrone; in assenza di conferma il verdetto resta `SKIPPED_UNPAIRED (async-202-unconfirmed)` senza gonfiare `unverified_ratio`.
