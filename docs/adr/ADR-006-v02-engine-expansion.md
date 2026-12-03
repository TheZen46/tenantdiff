# ADR-006: Espansione Architetturale v0.2.0 (HAR, Sessioni Stateful, `TD006` FK-Injection, Baseline CLI)

## Stato
Approvato per il ciclo di sviluppo **`v0.2.0`** sul branch `dev/v0.2` (successivo al freeze e rilascio `v0.1.0`).

## Contesto
La release `v0.1.0` (`7.763` righe Go non-test, `1` dipendenza esterna) ha validato il nucleo differenziale stateless Read-Only + mutazioni `PUT`/`PATCH`/`DELETE` exact-URL su Grafana, Directus e Gitea (`0%` FPR `CONFIRMED`, `0.00%` `unverified_ratio`). Tuttavia quattro esigenze operative reali erano state esplicitamente rinviate a `v0.2+`:

1. **Ingestione browser / E2E reali via HAR 1.2:** molti team dispongono già di sessioni Playwright, Cypress, Chrome DevTools o mitmproxy esportate in formato HAR invece di voler strumentare un proxy localhost in tempo reale.
2. **Sessioni stateful mid-flight (`auth.refresh`, `cookie_jar`, CSRF dinamico):** token a vita breve, refresh OAuth con *reuse detection* e cookie/CSRF rotanti causavano `AUTH_BROKEN` (`exit 2`) o `INCONCLUSIVE` quando scadevano durante run lunghi.
3. **Vettori Write-Side avanzati (`TD006`, Sub-Action Parent Match, `202` async polling):** vulnerabilità reali come Directus `CVE-2024-6534` (`PATCH /presets/{id_B}` con `"user": "<id_A>"`) operano tramite *foreign-key / owner reassignment* sulla risorsa di B, mentre API moderne espongono sub-azioni (`POST /items/{id}/archive`) o risposte `202 Accepted` asincrone.
4. **Igiene SARIF & ciclo di vita Baseline:** in ambienti CI rumorosi con `Trace_B` parziale, includere finding `SUSPECTED` in SARIF produce alert fatigue su GitHub Code Scanning; inoltre mancavano comandi CLI per generare, verificare e potare (`init`/`verify`/`prune`) `tenantdiff.baseline.json`.

## Audit Toolchain Go (`go.mod`)
- **Direttiva attuale:** `go 1.27.4` in `go.mod` con `1` sola dipendenza diretta (`go.yaml.in/yaml/v3 v3.0.6`).
- **Analisi codice:** i pacchetti `internal/*` e `cmd/tenantdiff` utilizzano feature stdlib consolidate da Go `1.23+` (`maps.Keys`, `slices.Sorted`, `bytes.Clone`, `min`/`max`, `sync/atomic`), senza costrutti esclusivi di Go `1.27`.
- **Decisione:** mantenere `go 1.27.4` in `go.mod` perché allinea esattamente il toolchain locale e il DB stdlib di `govulncheck` con `actions/setup-go` (`go-version-file: go.mod`) su `ubuntu-latest`, evitando falsi positivi/mismatch del compilatore ed evitando comunque sintassi `1.27`-only per massimizzare la portabilità verso Go `1.24+`.

## Decisioni Architetturali

### 1. Budget e Confine Dipendenze (`v0.2.0`)
- **Zero nuove dipendenze esterne:** `go.mod` resta bloccato a `go.yaml.in/yaml/v3` per tutto `v0.2.0`. Tutto il parsing HAR, base64, concurrency single-flight, cookie/CSRF store, FK injection, SARIF filtering e CLI usa esclusivamente la stdlib Go (`CGO_ENABLED=0`).
- **Budget complessità v0.2.0:** tetto massimo **`<= 12.500` righe Go non-test** (codice modulare e leggibile; nessun micro-LOC golfing).
- **Retrocompatibilità totale v1.0:** ogni configurazione `tenantdiff.yaml` (`schema_version: 1`) e traccia `trace.jsonl` (`schema_v: 1`) valida su `v0.1.0` continua a funzionare senza modifiche. `actors.<id>.auth.csrf` viene sbloccato da `v0.2+`-rejected e validato deterministicamente.

### 2. Invarianti del DAG dei Pacchetti
- Aggiunto **`internal/har`** come leaf converter che può importare **solo stdlib + `internal/trace`** (mai `internal/auth`, `internal/executor`, `internal/oracle` o `internal/recorder`).
- `internal/auth` può importare solo stdlib + `internal/config`.
- `internal/oracle` non esegue mai I/O HTTP o processi esterni (importa solo stdlib + `internal/config`, `internal/trace`, `internal/align`).
- `internal/executor` resta l'unico orchestratore tra `config`, `trace`, `align`, `auth` e `oracle`.
- `cmd/tenantdiff` orchestra CLI (`record`, `import-har`, `check`, `baseline`, `version`).

### 3. Nuovi Contratti Canonici v0.2.0
1. **Regola `TD006` (`BOLA_FK_INJECTION`, `CWE-639`):**
   - `ConfirmBasis`: `C4_CAUSAL_FK_INJECTION`.
   - Applicata quando un attore `B` invia una mutazione sulla propria risorsa (`R_B`) sostituendo un campo owner/FK (`user`, `user_id`, `owner_id`, `org_id`, `tenant_id` o `mutations.fk_fields`) con l'identificativo di `A`.
   - Promozione a `CONFIRMED` (`exit 1`) **esclusivamente** su prova causale osservata nel read-back (`S_after_B` espone l'FK/owner di `A` persistito, oppure `S_after_A` ottiene accesso `2xx` a `R_B` negato in `S_before_A`, oppure leak canary di `A`). Silent-ignore o normalizzazione forzata verso `id_B` -> `PASS`.
2. **Async `202 Accepted` (`SKIPPED_UNPAIRED: async-202-unconfirmed`):**
   - Quando `--async-wait > 0` (default `2s`), una mutazione che restituisce `202 Accepted` esegue fino a `3` poll read-back con backoff esponenziale dentro il budget residuo.
   - Se lo stato target si materializza -> `CONFIRMED`; se rimane in sospeso a fine attesa -> `SKIPPED_UNPAIRED` con `reason = "async-202-unconfirmed"` (senza gonfiare `unverified_ratio` e senza falsi `PASS`).
3. **Sessioni Stateful e Refresh (`internal/auth`):**
   - `auth.refresh`: comando shell-free con protezione Single-Flight Mutex + Epoch Versioning (`1` solo leader invoca `refresh` su N worker concorrenti che ricevono `401`).
   - `auth.session_mode`: `stateless` (default) o `cookie_jar` (isolato per singolo attore in RAM; `http.Client.Jar` resta `nil` per evitare contaminazione cross-attore sul transport condiviso).
   - `auth.csrf`: estrazione e propagazione automatica token CSRF da cookie `Set-Cookie` per-attore + opzionale `bootstrap_url`.
4. **SARIF Noise Filter & Baseline CLI:**
   - Flag `--sarif-min-severity confirmed|suspected` (default `confirmed` per azzerare il rumore warning su GitHub Code Scanning).
   - Sottocomando `tenantdiff baseline init|verify|prune` deterministico.

## Conseguenze
- **Positive:** copertura diretta di vettori reali stile Directus `CVE-2024-6534`, workflow Playwright/Chrome HAR zero-proxy, resilienza con token scadenti o protetti da CSRF e zero regressioni sui contratti `v0.1.0`.
- **Trade-off espliciti:** la mutazione `TD006` richiede `--allow-mutations --trace-b` su target loopback o `ephemeral: true` perché modifica potenzialmente ownership/campi su `R_B`. `internal/har` decodifica solo payload base64 di tipo testuale/JSON e scarta binari opachi.
