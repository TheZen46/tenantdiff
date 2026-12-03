# 02 - Specifiche Formali dei Contratti, Schemi e Output (v0.1)

> **Stato:** Specifica formale congelata per v0.1 (allineata a Gate 3 / Fase 4 / `ADR-002`..`ADR-004`, regime rigoroso ZERO CODE: nessun blocco di codice sorgente eseguibile).

---

## 1. Producer Nativo: Reverse Proxy HTTP Passivo su Localhost (`tenantdiff record`)

### 1.1 Semantica di Forwarding 1:1 e Confini di Rete
- **Bind di default sicuro:** ascolta esclusivamente su loopback (`127.0.0.1:<port>` o `[::1]:<port>`). Il bind su `0.0.0.0` è vietato di default ed esige il flag esplicito `--unsafe-bind` (solo reti bridge Docker isolate).
- **Forwarding trasparente stdlib Go:** inoltra metodo HTTP, path grezzo (preservando `EscapedPath`/`RawPath` senza corrompere `%2F`/`%2B` o trailing slash), query string originale, header e body verso `--upstream`, preservando intatto `req.Host` ricevuto dal client (supporto nativo multi-tenancy a sottodominio) salvo override esplicito `--rewrite-host`.
- **Zero interferenza funzionale:** errori di scrittura sul file di traccia non alterano mai la risposta restituita al client di test; il buffer in memoria calcola l'eventuale troncamento oltre **`256 KiB`** (`262.144` byte) su confine UTF-8 valido mentre inoltra il payload integrale all'app.
- **Limiti espliciti v0.1:** solo HTTP/1.1 in chiaro lato client -> proxy (**ZERO MITM HTTPS**, nessuna CA locale). Connessioni HTTPS verso upstream locale self-signed consentite solo con `--upstream-insecure-tls`. Esclusi WebSocket, SSE (`text/event-stream`), gRPC e `h2c` (inoltrati passthrough e contati in `skipped_streaming_requests`).

### 1.2 Redazione Streaming in Scrittura ed Esclusioni Automatiche
La redazione avviene in RAM **prima** di scrivere la riga su `trace.jsonl` (file creato con permessi `0600` su POSIX, scrittura atomica protetta da mutex):

| Elemento | Azione Obbligatoria del Recorder in Scrittura |
| :--- | :--- |
| **Attribuzione Identità** | Imposta `actor` dal flag `--actor <actor_id>` (oppure da header locale `X-TenantDiff-Actor`, sempre strippato prima dell'inoltro all'upstream). |
| **Header Richiesta Vietati** | Rimuove case-insensitive `Authorization`, `Proxy-Authorization`, `Cookie`, `X-API-Key`, `X-Auth-Token`, `X-Access-Token`, `X-Session-Token`, `X-CSRF-Token`, `X-XSRF-Token`, `X-Amz-Security-Token`, `X-Amz-Signature`, `DPoP`. |
| **Header Risposta Vietati** | Rimuove case-insensitive `Set-Cookie`, `Set-Cookie2`, `X-CSRF-Token`, `X-Auth-Token`. |
| **Chiavi JSON Body Sensibili** | Sostituisce ricorsivamente con `"[REDACTED]"` i valori di chiavi denominate `password`, `passwd`, `secret`, `access_token`, `refresh_token`, `id_token`, `client_secret`, `private_key`, `csrf_token`. |
| **Rumore Escluso Automaticamente** | Scarta `OPTIONS`, `CONNECT`, `TRACE`, risposte non-`2xx`, asset statici (`.js`, `.css`, `.map`, `.png`, `.jpg`, `.svg`, `.ico`, `.woff*`) ed endpoint auth standard (`/login`, `/logout`, `/signin`, `/signout`, `/oauth/*`, `/auth/token`, `/auth/refresh`, `/csrf-token`, `/.well-known/*`). |

---

## 1B. Producer HAR 1.2 Offline (`tenantdiff import-har`, v0.2.0)

`tenantdiff import-har` converte archivi **HAR 1.2** esportati da Playwright (`recordHar`), Chrome DevTools, Firefox o mitmproxy in `trace.jsonl` v1.0 (`0600`):
- **Flag principali:** `--in <file.har>`, `--out <trace.jsonl>`, `--actor <id>`, `--target-host <host|*.domain>` (alias `--include-host`), `--actor-header <header>`, `--actor-host-map <host1=a1,host2=a2>`, `--include-non2xx`, `--summary-json`.
- **Decodifica `base64` selettiva:** i payload `response.content.encoding: "base64"` vengono decodificati solo per MIME testuali/JSON UTF-8 validi; asset binari (`image/*`, `font/*`, `application/octet-stream`, `application/pdf`, `application/wasm`) vengono scartati (`skipped_binary`).
- **Redazione preventiva integrata:** applica in RAM `RedactRawURL`, `RedactHeaders`, `RedactJSONBody` e `MatchSecretPattern` prima di scrivere su disco, garantendo **0 hit Secret-Tripwire** su `trace.ParseFile(..., StrictSecrets: true)` e rispetto del cap `256 KiB` (`truncated: true`).

---

## 2. Specifica Formale `trace.jsonl` (Schema v1.0)

Formato file: **NDJSON / JSON Lines** UTF-8 (una riga = un oggetto JSON completo per scambio HTTP). Righe vuote ignorate; campi sconosciuti ignorati con singolo warning aggregato (*forward-compatibility*).

### 2.1 Tabella Formale dei Campi (Lato Emitter *In-Process* e Recorder)

| Campo | Stato (Emitter Utente) | Tipo | Limiti & Default | Normalizzazione & Semantica Parser Go (`internal/trace`) |
| :--- | :--- | :--- | :--- | :--- |
| **`actor`** | **Obbligatorio** | `string` | `[a-zA-Z0-9_-]`, max `64` char | Identificatore logico dell'attore definito in `tenantdiff.yaml`. Sostituisce `Authorization`/`Cookie` raw. Deve esistere in config (`exit 2`). |
| **`method`** | **Obbligatorio** | `string` | `GET`, `HEAD`, `OPTIONS`, `POST`, `PUT`, `PATCH`, `DELETE` | Normalizzato uppercase. Metodi non supportati scartati in `SKIPPED_POLICY`. |
| **`url`** | **Obbligatorio** | `string` | Non vuota, max `8192` byte | Path+query relativa o URL assoluta. Il parser rimuove `#...`, preserva `EscapedPath` e l'ordine esatto dei parametri query (senza usare `url.Values` che distrugge `+` e ordine). |
| **`status`** | **Obbligatorio** | `integer` | `100..599` | Solo `2xx` entrano come sorgenti eleggibili; `3xx`/`4xx`/`5xx` scartate senza errore (evita filtri nell'emitter utente). |
| **`res_body`** | **Obbligatorio se presente** | `JSON \| string \| null` | Max `256 KiB`; default `null` | Corpo risposta dell'attore sorgente (decodificato con `UseNumber()` per preservare interi 64-bit > `2^53`). Omesso/`null` per `204` o risposte vuote. |
| **`req_body`** | **Obbligatorio se presente** | `JSON \| string \| null` | Max `256 KiB`; default `null` | Corpo richiesta. Omesso/`null` per `GET`/`DELETE` senza body (per `GET` bastano **5 campi**). |
| **`host`** | Opzionale *(popolato dal Proxy)* | `string` | Max `255` char; derivato da `url` o `target.base_url` se omesso | Valore esatto dell'header `Host` osservato (`req.Host`). Fondamentale per multi-tenancy a sottodominio/virtual-host. |
| **`req_headers`** | Opzionale | `map<string, string>` | Default `{}`; max `64` voci, `4 KiB`/valore | **Solo header funzionali non-segreti** (`Content-Type`, `Accept`, `If-Match`, `X-Tenant-ID`, `X-Api-Version`). Chiavi normalizzate lowercase. |
| **`res_headers`** | Opzionale | `map<string, string>` | Default `{}`; max `64` voci, `4 KiB`/valore | Header di risposta non-segreti (`Content-Type`, `ETag`, `Cache-Control`, `Vary`, `Location`, `Link`). |
| **`route_hint`** | Opzionale | `string` | Max `512` char | Template rotta noto al framework (`GET /invoices/:id`); ha precedenza massima sull'inferenza ID. |
| **`test_name`** | Opzionale | `string` | Max `256` char | Nome del caso di test emittente (mostrato nei report per velocizzare il triage). |
| **`seq`** | Opzionale | `integer` | `>= 0`; default indice riga 1-based | Ordinamento logico per collassare retry/polling intra-traccia. |
| **`truncated`** | Opzionale | `boolean` | Default `false` | Se `true` (o body > `256 KiB`), la riga non entra nell'oracolo JSON ed è contata in `SKIPPED_POLICY (body-truncated)`. |
| **`schema_v`** | Opzionale | `integer` | Default `1` | Se `> 1` -> fail-fast `exit 2` (versione schema non supportata). |

*Cap totale per singola riga NDJSON:* **`600 KiB`**. Tutti i payload con `Content-Type` diverso da `application/json` / `*+json` (CSV, PDF, HTML, binari, immagini, multipart) in v0.1 vengono scartati esplicitamente e contabilizzati in `SKIPPED_POLICY (non-json-payload)`.

### 2.2 Le 4 Precondizioni Non Negoziabili per l'Emissione *In-Process*
L'emitter diretto da `TestClient`/`supertest`/`httptest`/`MockMvc` (~15 righe lato utente) è valido **solo** tramite barriera *Check-Before-Teardown* o step CI sequenziale con tutte e 4 queste condizioni soddisfatte:
1. **DB Persistente Committato:** nessun rollback transazionale per-test (`BEGIN ... ROLLBACK`) né SQLite `:memory:`; i record creati devono sopravvivere fino alla conclusione di `tenantdiff check`.
2. **Server HTTP Vivo al Replay:** la porta `DialTarget` deve restare in ascolto durante tutto `tenantdiff check`.
3. **Credenziali HTTP Autentiche:** nessuna iniezione/bypass di autenticazione (`force_authenticate` o `dependency_overrides` auth).
4. **Zero Mock sul Path di Autorizzazione & Scrittura Atomica:** DB/RBAC/policy reali attivi; in test paralleli, un file per worker poi concatenato per evitare righe spezzate, sempre senza scrivere segreti raw.

### 2.3 Regole Formali del Secret-Tripwire (Parser Go)
Il parser ispeziona ogni riga di `trace.jsonl` prima del replay:
- **Header vietati (`req_headers`/`res_headers`):** `authorization`, `proxy-authorization`, `cookie`, `set-cookie`, `set-cookie2`, `x-api-key`, `api-key`, `x-auth-token`, `x-access-token`, `x-session-token`, `x-csrf-token`, `x-xsrf-token`, `csrf-token`, `x-amz-security-token`, `x-amz-signature`, `dpop`.
- **Query param vietati in `url`:** `token`, `access_token`, `id_token`, `refresh_token`, `api_key`, `apikey`, `auth`, `secret`, `password`, `passwd`, `jwt`, `session_id`, `sid`, `signature`, `x-amz-signature`, `x-amz-credential`, `x-amz-security-token`.
- **Pattern valore vietati (header, url, `req_body`):** JWT a 3 segmenti `eyJ...`, blocchi PEM `BEGIN ... PRIVATE KEY`, prefissi provider (`AKIA...`, `ghp_`, `gho_`, `github_pat_`, `sk_live_`, `rk_live_`, `xox...`) e chiavi JSON `password`, `passwd`, `client_secret`, `refresh_token` non redatte.
- **Reazione deterministica:** i segreti rilevati non sono **mai** usati al replay né stampati nei log. In ambiente CI (`CI=true`, `pr-gate`, `nightly-deep`) o se il file è in una directory Git non ignorata -> **`exit 2` immediato (`SECRET_IN_TRACE`)**. Solo in TTY locale su file temporaneo/ignorato emette warning rosso + strip in RAM (convertibile in errore con `--strict`).

---

## 3. Specifica Formale `tenantdiff.yaml` (Schema v1.0)

Un singolo file dichiarativo per repository (<40 righe concettuali), validato fail-fast (`exit 2`) prima di qualsiasi richiesta HTTP. **Tagli v0.1 consolidati:** assenti `target.openapi` (v0.2+), `actors.<id>.auth.csrf` duplicato (v0.2+) e blocchi `profiles.<name>` custom (v0.2+: solo i 2 preset CLI `pr-gate` e `nightly-deep` più flag CLI).

### 3.1 Tabella Completa dei Blocchi e delle Chiavi v1.0

| Chiave | Tipo | Obblig. | Default | Regole di Validazione Fail-Fast (`exit 2`) |
| :--- | :--- | :--- | :--- | :--- |
| **`schema_version`** | `integer` | **Sì** | - | Deve essere esattamente `1`. |
| **`target.base_url`** | `string` (URL) | **Sì** | Override via CLI/env | Schema `http` o `https` valido; vietato `user:pass@host` nell'URL (`exit 2`). |
| **`target.ephemeral`** | `boolean` | No | `false` | Obbligatorio `true` per attivare `--allow-mutations` se `base_url` non è loopback (`localhost`/`127.0.0.1`/`[::1]`). |
| **`target.write_canary`** | `string` | No | `td-canary-<runid>` | Usato solo in `--allow-mutations` come base *type-preserving*. Max `64` char ASCII stampabili. |
| **`actors`** | `map<actor_id, Actor>` | **Sì** | - | Almeno `2` attori distinti (1 sorgente presente in `Trace_A` + 1 verifica con `tenant` o `role` diverso). `anonymous` è built-in implicito riservato. |
| **`actors.<id>.tenant`** | `string` | **Sì** | - | Etichetta logica di tenant. `tenant` diverso -> BOLA; stesso `tenant` con `role` diverso -> BFLA. |
| **`actors.<id>.role`** | `string` | No | `"default"` | Ruolo logico per ordinamento BFLA (`policy.role_hierarchy` opzionale). |
| **`actors.<id>.base_url`** | `string` (URL) | No | Eredita `target.base_url` | Override URL/sottodominio dell'attore; stesse regole di sicurezza di `target.base_url`. |
| **`actors.<id>.context`** | `map<string, string>` | No | `{}` | Header contesto non-segreti (`Host`, `X-Tenant-ID`). Sottoposto a Secret-Tripwire (`exit 2` se contiene auth). |
| **`actors.<id>.auth.env`** | `map<string, EnvSpec>` | Condiz. | - | **Modo 1:** mappa nome header -> `{ var, prefix }`. Mutuamente esclusivo con `acquire`. Env vuota/assente -> `exit 2`. |
| **`actors.<id>.auth.acquire`** | `list<string>` (`argv`) | Condiz. | - | **Modo 2:** comando pre-run eseguito una volta senza shell (`/bin/sh` mai invocato). Timeout `acquire_timeout_seconds` (default `15s`, max `60s`). |
| **`actors.<id>.auth.refresh`** | `list<string>` (`argv`) | No | `[]` | *(v0.2.0)* Comando shell-free (`op: "refresh"`) invocato una sola volta per epoch tramite Single-Flight Mutex su `401`/login wall mid-run. Timeout `refresh_timeout_seconds` (default `15s`), `max_refreshes` (default `3`, max `20`). |
| **`actors.<id>.auth.session_mode`** | `string` | No | `"stateless"` | *(v0.2.0)* `"stateless"` (default) oppure `"cookie_jar"` (jar isolato in RAM per singolo attore, `http.Client.Jar` resta `nil`). |
| **`actors.<id>.auth.csrf`** | `object` (`cookie_name`, `header_name`, `bootstrap_url`) | No | `nil` | *(v0.2.0)* Propaga automaticamente il cookie CSRF ruotato sull'header indicato in modalità `cookie_jar`. |
| **`actors.<id>.verify_url`** | `string` (path) | **Obblig. senza `Trace_B`** | Inferito da `Trace_B` se presente | Endpoint `GET` self-scoped `2xx` per Pre-Flight e Auth Circuit Breaker. **Senza `Trace_B` la mancanza provoca `exit 2`**, salvo flag esplicito `--allow-unverified-auth`. |
| **`tenant_context`** | `object` (`headers`, `query_keys`, `path_slots`, `values`: `map<slot_name, map<actor_id, string>>`) | No | vuoto | Dichiara esplicitamente identificatori/parametri di contesto tenant a slot nominati per generare Hybrid-Swap deterministico `O(1)` senza dipendere dall'ordine di liste (obbligatorio per Hybrid-Swap senza `Trace_B`). |
| **`canaries`** | `map<actor_id, list<Canary>>` | Condiz. | `{}` | Lista valori privati (`value`, opzionale `name` logico per log CI, opzionale `scope: admin` per BFLA). Minimo `6` char ciascuno. Vedi matrice §3.2. |
| **`policy.shared_endpoints`** | `list<string>` | No | `[]` | Rotte intenzionalmente pubbliche/condivise (`<METHOD> <route_template>`). Escluse da `CONFIRMED`/`SUSPECTED` (`SKIPPED_POLICY`). |
| **`policy.admin_only`** | `list<string>` | No | `[]` | Rotte dichiarate esplicitamente riservate a ruoli admin (abilita promozione BFLA `C3`). |
| **`policy.baseline`** | `string` (path) | No | `tenantdiff.baseline.json` | Percorso file baseline; se assente è trattato come baseline vuota. |
| **`policy.max_inconclusive_ratio`** | `float` (`0.0..1.0`) | No | **`0.20`** | Soglia massima di `unverified_ratio` oltre la quale scatta `exit 2`. |
| **`mutations.fk_fields`** | `list<string>` | No | `[]` | *(v0.2.0)* Nomi di campi FK/owner aggiuntivi oltre al set predefinito (`user`, `user_id`, `owner`, `owner_id`, `org_id`, `organization_id`, `tenant_id`, `project_id`, `account_id`) per `TD006`. Elementi vuoti rifiutati con `exit 2`. |

### 3.2 Matrice Validazione Input Oracolo & Fix Canary Audit (Gate 2 & Gate 3)

| Combinazione Input | Avvio Pre-Flight | Esito Canary Audit Post-`A1` |
| :--- | :--- | :--- |
| **`Trace_A` + `canaries` (senza `Trace_B`)** | **VALIDO** se ogni attore auth ha `verify_url` (o `--allow-unverified-auth`), altrimenti **`exit 2`**. `--allow-mutations` bloccato (`exit 2`). | `0` match canary in `A1` -> **`exit 2` (`CANARY_AUDIT_FAILED`)**; `>= 1` match -> OK (warning `missing_canaries[]` se parziale). |
| **`Trace_A` + `Trace_B` senza `canaries`** | **VALIDO** (Twin-Trace puro: abilita `V_shared` e Hybrid-Swap). | **Audit non bloccante (OK):** `0` canary dichiarati con `Trace_B` presente non blocca mai il run. |
| **`Trace_A` + `Trace_B` + `canaries`** | **VALIDO** (massima copertura e precisione). | `0` match canary in `A1` -> **`exit 2` (`CANARY_AUDIT_FAILED`)**; `>= 1` match -> OK (warning `missing_canaries[]` se parziale). |
| **`Trace_A` senza `canaries` E senza `Trace_B`** | **INVALIDO -> `exit 2` immediato (`INSUFFICIENT_ORACLE_INPUT`)**. | Bloccato prima di lanciare sonde HTTP. |

### 3.3 Preset CLI `pr-gate` vs `nightly-deep`
- **`pr-gate` (default):** `read-only` assoluto (`allow_mutations: false`), budget `90s` sul **solo runtime CLI di `tenantdiff check`**, `K=1` canary-aware per template, `workers: 8`, short-circuit al primo `CONFIRMED`, blocca (`exit 1`) solo su `CONFIRMED`.
- **`nightly-deep`:** budget esteso (`900s` default via flag), `K=N` fisso configurabile, `workers: 4` (mutazioni serializzate per risorsa), `--allow-mutations` (`experimental`) attivabile se `localhost` o `ephemeral: true` **e** `Trace_B` presente; richiede `token_ttl >= max_run_duration` (niente `refresh` mid-flight in v0.1).

---

## 4. Contratto Pre-Run Auth Hook `acquire` (In RAM, Cookie Statici, Zero Jar Stateful)

L'acquisizione pre-run viene invocata **una sola volta** per ciascun `actor_slot` configurato con `auth.acquire`, **senza** `refresh` o `sign` mid-flight (v0.2):
- **Esecuzione:** `exec.CommandContext` diretto su `argv` (nessuna shell), timeout `15s` default (scadenza -> `exit 2` `ACQUIRE_TIMEOUT`). Eredita le env CI più `TENANTDIFF_ACTOR_SLOT` e `TENANTDIFF_TARGET`.
- **Input JSON `stdin`:** `schema_version` (`"1.0"`), `op` (`"acquire"`), `actor_slot`, `target`, `virtual_host` (opz.).
- **Output JSON `stdout` (cap `64 KiB`, solo in RAM, DIVIETO ASSOLUTO di logging):**
  - `schema_version`: deve essere `"1.0"` (altrimenti `exit 2`).
  - `headers`: mappa `string -> string` (es. `Authorization`, `X-API-Key`, eventuale `X-CSRF-Token` statico).
  - `cookies`: array di `{ name, value }` assemblati in un **header `Cookie` statico** per quell'attore. **Esclusione cookie jar stateful (`Client.Jar = nil`):** eventuali header `Set-Cookie` di rotazione ricevuti nelle risposte durante il replay vengono **rigorosamente ignorati** (se la sessione si invalida mid-run, scatta l'Auth Circuit Breaker -> `exit 2`).
  - `host_override`: virtual host / sottodominio dell'attore (`req.Host` disaccoppiato da `DialTarget` TCP).
  - `healthcheck_path`: opzionale, usato solo se coerente con `verify_url` dichiarato in config (non sostituisce l'obbligo di `verify_url` senza `Trace_B`).
- **Vincolo:** almeno uno tra `headers` e `cookies` deve essere non vuoto (`exit 2` `ACQUIRE_EMPTY_CREDENTIALS`); exit code `!= 0` -> `exit 2` (`ACQUIRE_FAILED`), mostrando al massimo `4 KiB` di `stderr`.

---

## 5. Specifica Formale `tenantdiff.baseline.json` (Schema v1.0)

File JSON deterministico (chiavi ed `entries` ordinati lessicograficamente) gestito tramite lettura in `tenantdiff check` e comandi CLI `tenantdiff baseline init`, `tenantdiff baseline verify` (rileva entry stale con `exit 1`) e `tenantdiff baseline prune` (rimuove le entry stale mantenendo intatte le soppressioni attive). `expires_at` resta deferito oltre `v0.2.0`.

### 5.1 Fingerprint Deterministico `tdv1:<32 hex>` (Distinto dal `partialFingerprints` SARIF)
- **Fingerprint Baseline (`tdv1:<32 hex>`, field-sensitive):** calcolato con `SHA-256` su 7 componenti separati da `\x00`:
  1. `rule_id` (`TD001`..`TD006`)
  2. `method` (uppercase)
  3. `route_template` (forma normalizzata, indipendente dal singolo ID)
  4. `source_actor`
  5. `probe_actor` (`tenant_b`, `anonymous`, `role_low`, ecc.)
  6. `probe_context_mode` (`native_context` o `spoofed_source_context`)
  7. `leaked_fields_canonical`: lista **ordinata e deduplicata** dei JSON path normalizzati esposti (indici collassati in `[*]`).
- **Invariante Anti-Regressione:** l'esposizione di anche un solo campo nuovo modifica il componente #7 -> nuovo fingerprint -> la vecchia baseline **non** sopprime il finding (`exit 1`). Vietate wildcard/regex in baseline v1.0.

### 5.2 Tabella Campi di `tenantdiff.baseline.json`

| Campo | Tipo | Obblig. | Vincoli & Semantica |
| :--- | :--- | :--- | :--- |
| `schema_version` | `integer` | **Sì** | Valore fisso `1`. |
| `entries[].fingerprint` | `string` | **Sì** | `tdv1:<32 hex>`. Univoco (`exit 2` su duplicati). |
| `entries[].rule_id`, `method`, `route_template`, `source_actor`, `probe_actor`, `probe_context_mode` | `string` | **Sì** | Metadati leggibili in code review. |
| `entries[].leaked_fields` | `array<string>` | **Sì** | Lista esatta ordinata dei JSON path approvati. |
| `entries[].reason` | `string` | **Sì** | Da `8` a `240` char: motivazione obbligatoria dell'eccezione. |
| `entries[].created_at` | `string` | **Sì** | Timestamp RFC3339 UTC. |

---

## 6. Contratti di Output, SARIF `partialFingerprints` e Mascheramento CI

### 6.1 Report Terminale ("Regola dei 10 Secondi" & Bilancio Chiuso 100%)
1. **Header Verdetto:** stato (`FAIL` / `PASS` / `INTEGRITY_ERROR`), `exit_code`, profilo, modalità (`read-only` / `experimental-mutations`), `degraded` (`true`/`false`), durata, `redaction_mode`.
2. **Schede Finding (max 10-12 righe, deduplicate per `fingerprint`):** prioritizzate per `CONFIRMED` poi `SUSPECTED`; mostrano badge regola (`TD001`..`TD005`), attori, rotta, occorrenze `X/N`, `test_name`, evidenza differenziale, primi 6 `leaked_fields` sanitizzati, PoC `curl` sanitizzato e comando esatto per triage locale.
3. **Diagnostica Salute:** dettagli su errori `exit 2`, `missing_canaries[]`, `budget_exhausted`.
4. **Bilancio di Copertura Chiuso (sempre al 100% delle rotte uniche osservate):**
   - `Totale rotte uniche = E_eval + INCONCLUSIVE + SKIPPED_BUDGET + SKIPPED_UNPAIRED + SKIPPED_POLICY`.
   - `E_eval = PASS + CONFIRMED + SUSPECTED + BASELINED`.
   - `unverified_ratio = (INCONCLUSIVE + SKIPPED_BUDGET) / (E_eval + INCONCLUSIVE + SKIPPED_BUDGET)`.

### 6.2 JSON Report (`v1.0`) e SARIF `2.1.0`
- **Catalogo Regole (`TD001`–`TD006`):**
  - `TD001` (`BOLA_READ`, CWE-639)
  - `TD002` (`BOLA_PARTIAL_LEAK`, CWE-200)
  - `TD003` (`BOLA_UNAUTH`, CWE-862)
  - `TD004` (`BFLA_ACTION`, CWE-863)
  - `TD005` (`BOLA_MUTATION`, CWE-639)
  - `TD006` (`BOLA_FK_INJECTION`, CWE-639, *v0.2.0*)
- **Mappatura SARIF 2.1.0 (generata via stdlib `encoding/json`):** `CONFIRMED` -> `level: "error"`; `SUSPECTED` -> `level: "warning"`; `BASELINED`, `PASS`, `INCONCLUSIVE` e `SKIPPED_*` **non** vengono emessi in `results` (errori `exit 2` vanno in `toolExecutionNotifications`). In `v0.2.0` il flag `--sarif-min-severity` (default CLI: `confirmed`; valori ammessi: `confirmed` | `suspected`) filtra i `SUSPECTED` dal file SARIF inviato a GitHub Code Scanning mantenendo il conteggio invariato in JSON e terminale.
- **Specificazione `partialFingerprints` SARIF (Precisazione Tecnica Gate 3):**
  - `partialFingerprints["tenantdiff/v1"]` nel file SARIF deve essere calcolato **esclusivamente** su `(method, route_template, attack_vector, actor_pair)` (dove `attack_vector` è `rule_id + ":" + probe_context_mode` e `actor_pair` è `source_actor + "->" + probe_actor`), e **MAI** su file sorgente o numero di riga.
  - Ciò garantisce che l'ancoraggio di `physicalLocation` a `tenantdiff.yaml` riga 1 (nessun file/riga inventato su controller) **non** faccia collassare alert distinti su GitHub Code Scanning.
  - Il tracking GitHub resta quindi stabile per endpoint/vettore/coppia attori, mentre il blocco/soppressione locale usa il fingerprint field-sensitive `tdv1:` della baseline (§5.1) così da bloccare regressioni su nuovi campi.

### 6.3 PoC `curl` Sanitizzati & Mascheramento Scalari `CI=true`
- **Zero segreti nei PoC `curl`:** ogni header auth/cookie usa placeholder di variabile d'ambiente simbolica (es. `$TENANTDIFF_PROBE_AUTH`), mai token reali né cookie estratti da `acquire`; query param sensibili sostituiti con `<REDACTED_PARAM>`. I PoC per `PUT`/`PATCH`/`DELETE` recano sempre etichetta `[MUTAZIONE - NON ESEGUIRE SU PROD]`.
- **Mascheramento `CI=true`:** quando è rilevato un ambiente CI (`CI`, `GITHUB_ACTIONS`, `GITLAB_CI`, `CIRCLECI`, `BUILDKITE`, `TF_BUILD`), **tutti i valori scalari foglia** nelle evidenze (terminale, JSON Report) sono mascherati in forma strutturale (`type`, `len`, `matches_source_a`, `sha256_prefix`, oppure riferimento logico `canary:<nome>`). Nel file **SARIF 2.1.0** il divieto di includere valori di risposta, canary letterali e body grezzi è **assoluto anche in locale**.
