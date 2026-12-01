# ADR-005: Validazione Anti-"AI Toy" su Corpus Docker Reale (Single-Container SQLite + Holdout Blind)

## Stato
Approvato (Gate 2 / Gate 3 Opzione A Pulita: verificato il perimetro REST di Directus e Gitea).

## Contesto
Un tool di sicurezza sviluppato e verificato unicamente contro mock HTTP scritti dall'autore fallisce sistematicamente sulle API di produzione (campi volatili, endpoint pubblici `200 OK`, `/me`, paginazione vuota, autenticazione reale, RBAC complessi). Al tempo stesso, orchestrare stack multi-container pesanti (Postgres + Redis + MinIO + worker asincroni) in ogni runner CI gratuito soffocherebbe la capacità operativa di un singolo maintainer.

Inoltre, l'audit di Fase 3 e la verifica empirica sugli advisory per Gate 3 hanno chiarito due limiti precisi sui CVE inizialmente considerati:
1. **Directus `CVE-2024-6534`** riguarda un *owner reassignment* su risorsa propria (`PATCH /presets/{id_B}` iniettando `"user": "<id_A>"` nel body), ovvero un vettore di body/FK-injection su risorsa di B che appartiene a **v0.2**, non a `--allow-mutations` v0.1.
2. **Gitea `CVE-2026-20750`** (`GHSA-rw22-5hhq-pfpf` / `GO-2026-4370`, fix in `1.25.4`): la verifica della superficie API di Gitea conferma che i project board di organizzazione non dispongono di copertura REST API `/api/v1/orgs/{org}/projects` completa (lacuna tracciata upstream in `#36824`) e vivono sulle route Web UI (`routers/web/org/`, form HTML + `_csrf`), al di fuori del perimetro REST JSON v0.1.

## Decisione
1. **Repository separato `tenantdiff-benchmarks` (`Apache-2.0`) con confine black-box assoluto:**
   - Tutto il codice degli harness Docker e gli script di bootstrap vivono fuori dal repo `tenantdiff`, interagendo con le applicazioni target esclusivamente come container black-box esterni via HTTP e CLI ufficiali (nessun codice applicativo di terzi `AGPL-3.0` o `BSL 1.1` entra nel codebase `tenantdiff`).
2. **Corpus Tier-1 Pre-Release v0.1 (3 app OSS multi-tenant reali, Single-Container + SQLite: Opzione A Pulita):**
   - Esecuzione in job matrix CI separati (picco stimato `<= 1.5 GB` RAM `[ASSUNZIONE NON VERIFICATA]`):
     1. **Grafana OSS (`grafana/grafana:8.3.4` vs `8.3.5`, `AGPL-3.0` black-box: Training #1):** riproduce **`CVE-2022-21713`**, unico CVE storico reale non modificato nel corpus REST JSON v0.1 (Read IDOR Teams API su `/api/teams/:teamId`, `/api/teams/search`, `/api/teams/:teamId/members`), più scenario controllato BFLA/Unauth su route admin REST e Clean Negative su `8.3.5`.
     2. **Directus (`directus/directus`, `DB_CLIENT=sqlite3`, `BSL 1.1` black-box non-prod: Training #2):** etichettato esplicitamente come **Node.js Real-App FPR & Controlled Patch (`?fields=*` + `PATCH`/`DELETE` GET-paired)**. Copre lo stack Node.js reale (RBAC granulare, proiezioni `?fields=*` con guardia anti-filter-API, Hybrid-Swap, BFLA/Unauth, Write `PATCH`/`DELETE` GET-paired su collection `invoices` e Clean Negative su istanza RBAC sana). **`CVE-2024-6534` è spostato esplicitamente nella roadmap Tier-2 / v0.2.**
     3. **Gitea (`gitea/gitea:1.25.4+`, `MIT`: HOLDOUT BLIND):** congelato fuori da ogni tuning dell'oracolo fino all'Hard Freeze `v0.1.0-rc1`. **`CVE-2026-20750` è rimosso dal perimetro v0.1** (superficie Web HTML + `_csrf`); Gitea funge da Holdout Blind tramite i propri endpoint REST JSON nativi `/api/v1/` (Clean Negative puro su 2 org private + 1 repo pubblico + **3 patch controllate REST <10 righe**: Read/Hybrid-Swap/Partial Leak, Write `PATCH`/`DELETE` GET-paired, BFLA/Unauth).
3. **Reset stato SQLite & Criteri Go/No-Go:**
   - Reset dello stato tra Read-Only e `--allow-mutations` tramite copia dello snapshot SQLite consolidato (`<50 ms` di I/O `[ASSUNZIONE NON VERIFICATA]`, con fallback esplicito a stop/copia/start del container se il demone mantiene cache in RAM o lock sui file SQLite).
   - Separazione rigorosa nei report pubblici tra **CVE storici reali (`Grafana CVE-2022-21713`)**, **Patch controllate su codice reale** e **Clean Negative FPR**.
   - Hard blocker al rilascio `v0.1.0`: **`0%` FPR `CONFIRMED`** su tutti e 3 i Clean Negative; verifica di tutti e 3 gli exit code (`0`/`1`/`2`, inclusi i 3 rami di Canary Audit corretto); runtime `tenantdiff check` `<90s`; `unverified_ratio <= 20%` sui target di training; pubblicazione integrale dei risultati grezzi dell'Holdout Blind.

## Alternative Scartate
- **Mantenere `CVE-2024-6534` o `CVE-2026-20750` nel Tier-1 v0.1 come "fallimento atteso" o con harness Web HTML truccati:** scartato a Gate 3 (Opzione A Pulita) per onestà tecnica e coerenza con il perimetro REST JSON v0.1.
- **Stack multi-container pesanti (Plane `CVE-2026-27705`, Mattermost `CVE-2026-18476`, Outline `CVE-2026-41649`) in Tier-1 PR:** rinviati a **Tier-2 Weekly / v0.2**.
- **Benchmark solo su server mock custom:** scartato per evitare l'effetto "AI toy".

## Conseguenze
- **Positive:** corpus 100% allineato al perimetro REST JSON v0.1, eseguibile in container singoli leggeri su stack eterogenei (Go e Node.js), con Holdout Blind protetto contro l'overfitting.
- **Negative:** v0.1 viene rilasciata con **1 solo CVE storico reale non modificato (`Grafana CVE-2022-21713`)** affiancato da patch controllate su codice reale Directus/Gitea (scelta trasparente e difendibile, ma meno "vetrina" di 3 CVE reali).

## Cosa Sacrifica
1. **Quantità di CVE storici reali in Tier-1 v0.1:** spostando Directus `CVE-2024-6534` a v0.2 ed escludendo Gitea `CVE-2026-20750` (Web HTML), Tier-1 v0.1 poggia su 1 solo CVE reale (`CVE-2022-21713`) + patch controllate su codice OSS reale.
2. **Fedeltà infrastrutturale distribuita in v0.1:** Tier-1 sacrifica Redis, Postgres RLS e reverse proxy esterni (rinviati a Tier-2).
3. **Purezza OSI dei container target:** includere Directus (`BSL 1.1`) come black-box sacrifica la purezza "100% OSI anche negli harness esterni".
4. **Numeri cosmetici di marketing:** l'Holdout Blind espone pubblicamente eventuali limiti reali senza ritocchi post-hoc.

## Fuori Perimetro v0.1 (Rinviato a v0.2+)
- Directus `CVE-2024-6534` (`PATCH /presets/:id` body owner-reassignment su risorsa propria `id_B`, legato a `POST`/FK-injection v0.2).
- Suite Tier-2 multi-container (Plane `CVE-2026-27705`, Mattermost `CVE-2026-18476`, Outline `CVE-2026-41649` come nuovo Holdout Blind v0.2).
- Validazione automatica di Presigned URL su MinIO/S3 e form Web HTML multi-step (`_csrf`).
