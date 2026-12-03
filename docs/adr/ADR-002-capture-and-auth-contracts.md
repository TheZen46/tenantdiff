# ADR-002: Acquisizione Disaccoppiata, Contratto `trace.jsonl`, Lifecycle In-Process e Auth Hook Pre-Run

## Stato
Approvato (Gate 2 / Gate 3 / Fase 4: congelato per v0.1).

## Contesto
Le principali cause di fallimento degli scanner traffic-based in CI sono tre: (1) l'incubo dei certificati CA/TLS di un proxy MITM HTTPS dentro container eterogenei; (2) l'esposizione di segreti (JWT, cookie di sessione, API key, PII) nei file di traccia committati in Git o nei log CI; (3) i falsi negativi perfetti generati da test *in-process* su DB rollbackati (`404` al replay) e da sessioni/CSRF scaduti (`401`/`403` scambiati per protezione BOLA).

## Decisione
1. **Un solo producer nativo in v0.1 (Reverse Proxy HTTP/1.1 passivo su localhost) + specifica pubblica `trace.jsonl`:**
   - Il comando di registrazione avvia un reverse proxy HTTP/1.1 passivo su loopback (`127.0.0.1`, con opt-in esplicito per bridge Docker) basato esclusivamente su stdlib Go.
   - **Zero MITM HTTPS:** nessuna generazione di CA root né intercettazione TLS; preserva l'header `Host` per multi-tenancy a sottodominio ed esegue redazione streaming in RAM prima di scrivere `trace.jsonl`.
   - Il converter HAR 1.2 è **rimosso da v0.1** e rinviato a v0.2 per proteggere la sostenibilità di un singolo maintainer.
2. **Contratto `trace.jsonl` v1.0 minimale (zero segreti su disco + Secret-Tripwire):**
   - Schema NDJSON emettibile anche da test *in-process* in circa 15 righe lato utente senza SDK ufficiali del maintainer.
   - **Campi obbligatori minimali:** `actor` (identificatore logico che sostituisce credenziali raw), `method`, `url`, `status`, più `res_body` e `req_body` quando presenti (cap `256 KiB` ciascuno).
   - **Campi opzionali:** `host` (essenziale per app multi-sottodominio), `req_headers` (solo funzionali non-segreti), `res_headers` (non-segreti), `route_hint`, `test_name`, `seq`, `truncated`, `schema_v`.
   - **Secret-Tripwire nel parser Go:** ogni riga viene controllata contro una denylist di header auth, query param sensibili e pattern di segreti (JWT, chiavi private, token provider). In CI o su file tracciato in Git senza ignore, il rilevamento provoca `exit 2` immediato; i valori rilevati non sono mai usati nel replay né stampati nei log.
3. **4 Precondizioni non negoziabili per test *in-process* (`TestClient`, `supertest`, `httptest`, `MockMvc`):**
   L'emissione diretta di `trace.jsonl` da test *in-process* è valida **esclusivamente** tramite pattern *Check-Before-Teardown* (barriera prima dello shutdown) o step CI sequenziale quando coesistono tutte e 4 le condizioni:
   1. DB persistente committato (nessun rollback transazionale per-test né DB `:memory:`).
   2. Server HTTP raggiungibile via rete (`DialTarget`) vivo per tutta la durata di `tenantdiff check`.
   3. Credenziali HTTP reali validate dal middleware di autenticazione target (nessun `force_authenticate` / bypass in-memory).
   4. Nessun mock in-memory sul percorso di autorizzazione.
4. **Auth v0.1 chirurgica (Env Statiche + Pre-Run `acquire` in RAM + Cookie Statici senza Jar Stateful):**
   - Per ogni `actor_slot`, le credenziali vivono **solo in RAM** e vengono caricate una sola volta prima del replay tramite: (a) variabili d'ambiente statiche mappate su `headers` (`auth.env`), oppure (b) singolo comando esterno pre-run `acquire` eseguito direttamente via `argv` (senza shell) con payload JSON su `stdin`/`stdout` (cap `64 KiB`, `stdout` mai loggato in nessun livello di verbosità).
   - **Chiarimento Cookie Statici (Gate 3):** l'esclusione del cookie jar stateful in v0.1 (`Client.Jar = nil`) implica l'assemblaggio e l'invio dell'header `Cookie` statico restituito da `acquire` (o dichiarato in `auth.env`), **ignorando qualsiasi header `Set-Cookie` di rotazione ricevuto mid-run** durante il replay. Eventuali header CSRF statici vanno inclusi direttamente in `headers` (da `auth.env` o `acquire`), senza un blocco duplicato `auth.csrf` in YAML.
   - **Vincolo `verify_url` obbligatorio senza `Trace_B` (Gate 3):** in assenza di `Trace_B`, `actors.<id>.verify_url` è **obbligatorio** (`exit 2` se mancante, salvo flag esplicito `--allow-unverified-auth`) affinché il Pre-Flight possa verificare la liveness di B e `Identity(A) != Identity(B)`.
   - Requisito operativo esplicito: `token_ttl >= max_run_duration` (particolarmente critico per `nightly-deep`, poiché non esiste `refresh` mid-flight in v0.1).
   - **Auth Circuit Breaker (`exit 2`):** se durante il replay un attore accumula risposte `401` o redirect `302` a login / HTML inatteso, il runner esegue una singola verifica serializzata su `verify_url` (o `GET 2xx` nota da `Trace_B`): se fallisce (es. sessione ruotata/scaduta perché `Set-Cookie` è stato ignorato), l'attore transita a stato terminale `AUTH_BROKEN`, annulla le sonde residue come `INCONCLUSIVE` e impone `exit 2` (salvo `CONFIRMED >= 1`).

## Alternative Scartate
- **HAR 1.2 converter già in v0.1 insieme al proxy:** scartato per evitare la manutenzione simultanea di due parser HTTP/redaction e perché gli HAR contengono token raw e rumore browser.
- **MITM HTTPS Proxy integrato + CA locale:** scartato per l'esplosione di bug su trust store Node/Python/JVM/Docker.
- **Motore `refresh`/`sign` + Single-Flight Mutex + Epoch Versioning + CookieJar stateful in v0.1:** rinviato a v0.2 per evitare di ricostruire un engine di autenticazione complesso prima di validare l'oracolo core.
- **Blocco YAML duplicato `actors.<id>.auth.csrf`:** tagliato in Fase 4 (basta `headers` da `acquire` o `auth.env`).
- **SDK ufficiali *in-process* in 4-5 linguaggi:** scartati per proteggere la sostenibilità del singolo maintainer.

## Conseguenze
- **Positive:** zero segreti su disco o negli artifact CI/SARIF; setup proxy a zero errori CA su localhost; client HTTP completamente stateless e privo di race condition su cookie condivisi; eliminazione dei falsi negativi da token/sessioni scadute mid-run tramite `verify_url` obbligatorio + Auth Circuit Breaker.
- **Negative:** le API che ruotano cookie di sessione o token CSRF a ogni richiesta (invalidando il precedente) provocano `AUTH_BROKEN` -> `exit 2` in v0.1.

## Cosa Sacrifica
1. **Drop-in su unit test con rollback DB:** i test *in-process* basati su transazioni rollbackate non sono compatibili senza una configurazione CI con DB committato e teardown differito.
2. **Traffico HTTPS remoto o con firme HMAC/SigV4/DPoP:** esclusi dall'acquisizione proxy v0.1 e dalle firme mid-flight v0.1.
3. **HAR offline da browser e cookie jar stateful:** spostati a v0.2; app che ruotano cookie ad ogni hit non sono supportate in v0.1.
4. **Refresh automatico di sessioni corte in `nightly-deep`:** sacrificato in v0.1 (`token_ttl` deve coprire la run); un `401` mid-run interrompe l'attore con `exit 2` anziché rinnovare la sessione.

## Fuori Perimetro v0.1 (Stato in v0.2)
- Converter `HAR 1.2 -> trace.jsonl`: **implementato in v0.2.0 (`internal/har`, `tenantdiff import-har`)**.
- Hook `auth.refresh` con Single-Flight Mutex + Epoch Versioning: **implementato in v0.2.0 (`internal/auth.SessionManager`)**.
- Modalità opt-in per-attore `session_mode: cookie_jar` e blocco `auth.csrf` (rotazione `Set-Cookie` -> header CSRF con `http.Client.Jar == nil`): **implementati in v0.2.0**.
- Rimangono fuori perimetro v0.2: verbo `sign` persistente (HMAC/SigV4/DPoP), scraping CSRF da DOM HTML arbitrario, WebSocket, SSE, `h2c`, gRPC e MITM HTTPS.
