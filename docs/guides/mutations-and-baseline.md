# Guida Operativa: Mutazioni (`--allow-mutations`, `TD006`) e Ciclo di Vita Baseline

Questa guida copre l'esecuzione delle verifiche write-side (`--allow-mutations`), il rilevamento dell'ownership reassignment (`TD006`), le sub-azioni `POST`, il polling asincrono `202` e la gestione automatizzata di `tenantdiff.baseline.json`.

---

## 1. Safety Guard di `--allow-mutations`

`tenantdiff check --allow-mutations` esegue richieste `PUT`, `PATCH`, `DELETE` e sub-azioni `POST` contro l'API target ed è pensato esclusivamente per **ambienti effimeri o CI** con database ripristinabile (es. Docker container usa-e-getta o snapshot SQLite).

Condizioni obbligatorie (altrimenti `exit 2` immediato prima di inviare traffico):
1. **`--trace-b` presente:** serve per eseguire il *Self-Mutation Control Probe* su una risorsa di `tenant_b` (`R_B`) ed evitare falsi negativi/positivi CSRF o di validazione.
2. **Target sicuro:** `target.base_url` (o `--base-url`) punta a loopback (`127.0.0.1`, `localhost`, `::1`), **oppure** `tenantdiff.yaml` imposta `target.ephemeral: true`.

---

## 2. Copertura Write-Side `v0.2.0`

### 2.1 `TD005` (`BOLA_MUTATION`) e Sub-Action Parent Match (`POST`)
- **Exact-URL `PUT`/`PATCH`/`DELETE`:** accoppiate al `GET` corrispondente nel `Trace_A` rispettando la guardia anti-filter-API (se la mutazione ha query params, richiede match esatto sui query params del `GET`).
- **Sub-Action Parent Match:** endpoint RPC-style su risorsa singola (es. `POST /api/items/42/archive`) vengono accoppiati al `GET /api/items/42`. Le `POST` di creazione su collezioni (`POST /api/items`) restano invece escluse (`SKIPPED_UNPAIRED`).

### 2.2 `TD006` (`BOLA_FK_INJECTION` / Ownership Reassignment)
Molte vulnerabilità di autorizzazione (come **Directus `CVE-2024-6534`** su `PATCH /presets/{id}`) non permettono di modificare direttamente la risorsa di A, ma consentono a B di modificare la **propria** risorsa `R_B` sovrascrivendo un campo FK/ownership (es. `"user": "<id_A>"`) con l'identificativo di Tenant A.

Come configurare eventuali campi FK custom in `tenantdiff.yaml`:
```yaml
mutations:
  fk_fields:
    - "workspace_id"
    - "billing_owner_id"
```
Oltre ai campi configurati in `mutations.fk_fields`, `tenantdiff` verifica automaticamente i nomi standard: `user`, `user_id`, `owner`, `owner_id`, `org_id`, `organization_id`, `tenant_id`, `project_id`, `account_id`, risolvendo l'ID di `source_actor` da `S_before_A`, da `verify_url` (`/users/me` -> `id`/`data.id`) o da `tenant_context.values`.

### 2.3 Mutazioni Asincrone (`202 Accepted`) con `--async-wait`
```bash
tenantdiff check \
  --config tenantdiff.yaml \
  --trace-a trace_a.jsonl \
  --trace-b trace_b.jsonl \
  --profile nightly-deep \
  --allow-mutations \
  --async-wait 3s
```
Quando un endpoint mutativo risponde `202 Accepted`, `tenantdiff` effettua fino a 3 poll con backoff esponenziale dentro la finestra `--async-wait` (default `2s`). Se l'effetto causale si materializza entro la finestra, restituisce `CONFIRMED`; se resta in coda oltre il timeout, registra `SKIPPED_UNPAIRED (async-202-unconfirmed)` senza alzare `unverified_ratio`.

---

## 3. Gestione del Ciclo di Vita Baseline & Filtro SARIF

### 3.1 Ridurre il Rumore SARIF in Code Scanning (`--sarif-min-severity`)
Per default CLI (`confirmed`), `tenantdiff check --format sarif` emette in SARIF 2.1.0 **solo** finding deterministici `CONFIRMED` (`level: "error"`), evitando warning `SUSPECTED` nelle PR. Per includere anche i `SUSPECTED` durante triage periodici:
```bash
tenantdiff check --config tenantdiff.yaml --trace-a trace_a.jsonl --format sarif --sarif-min-severity suspected --out report.sarif
```

### 3.2 Flusso `baseline init` -> `verify` -> `prune`
1. **Genera report JSON e inizializza la baseline (`tdv1:`):**
```bash
tenantdiff check --config tenantdiff.yaml --trace-a trace_a.jsonl --trace-b trace_b.jsonl --format json --out report.json || true
tenantdiff baseline init --from report.json --out tenantdiff.baseline.json --reason "accepted-shared-reference-ticket-123"
```
2. **Verifica in CI se esistono eccezioni diventate obsolete (stale):**
```bash
tenantdiff baseline verify --baseline tenantdiff.baseline.json --from new_report.json
# Esce 0 se tutte le entry sono ancora attive, 1 se ci sono entry stale
```
3. **Rimuovi automaticamente le entry risolte mantenendo intatte quelle ancora valide:**
```bash
tenantdiff baseline prune --baseline tenantdiff.baseline.json --from new_report.json
```
La validazione dei fingerprint `tdv1:` resta rigorosamente **field-sensitive**: se una vecchia rotta in baseline inizia a esporre un campo JSON in più, il nuovo fingerprint non viene soppresso e blocca la CI con `exit 1`.
