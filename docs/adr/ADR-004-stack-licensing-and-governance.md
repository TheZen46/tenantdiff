# ADR-004: Stack Go, Licensing OSI `Apache-2.0`, Governance `DCO 1.1` e Guardrail Dipendenze

## Stato
Approvato (Gate 2: congelato dal commit iniziale).

## Contesto
`tenantdiff` deve funzionare come singolo eseguibile statico in pipeline CI poliglotte (Go, Python, Node/TS, JVM, Ruby, .NET) senza richiedere runtime esterni né infrastruttura server. Deve essere legalmente adottabile senza frizioni da team aziendali e sostenibile nel tempo da un singolo maintainer affiancato da contributori esterni della community AppSec e backend.

## Decisione
1. **Stack linguistico: Go con build `CGO_ENABLED=0` e approccio Stdlib-First:**
   - Compilazione statica cross-platform (Linux/macOS/Windows, amd64/arm64) priva di dipendenze C/sistema (zero rischio di linking involontario a librerie C copyleft).
   - Server proxy HTTP passivo, client HTTP di replay, gestione concorrenza, parsing JSON, hashing `SHA-256`, CLI `flag`/subcommand e rendering **SARIF 2.1.0** implementati direttamente su libreria standard Go (`net/http`, `encoding/json`, `crypto/sha256`, `testing`).
   - **Dipendenze esterne ammesse in v0.1 (minime e strette):** solo un parser YAML attivo tra **`go.yaml.in/yaml/v3`** (`Apache-2.0`) oppure **`github.com/goccy/go-yaml`** (`MIT`). **Vietato `gopkg.in/yaml.v3`** (repository originale archiviato e non più manutenuto). Esclusi da v0.1 parser OpenAPI (`kin-openapi`/`libopenapi`) e librerie SARIF esterne per azzerare il gonfiamento dell'albero transitivo.
2. **Politica rigorosa di Allowlist delle Licenze (dirette e transitive):**
   - Ammesse esclusivamente licenze permissive standard approvate OSI: `Apache-2.0`, `MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`.
   - Bloccate automaticamente in CI: `GPL-*`, `AGPL-*`, `LGPL-*`, `MPL-*`, `BSL-*`, `SSPL-*`, `UNLICENSED` e `UNKNOWN`.
3. **Licenza del progetto: `Apache-2.0` (standard OSI):**
   - Scelta al posto di `MIT` perché garantisce la concessione brevettuale esplicita e la clausola di ritorsione brevettuale (Sezione 3), mantenendo frizione legale quasi nulla nei flussi di procurement enterprise.
   - Scelta al posto di `MPL-2.0` e `AGPL-3.0-only` per massimizzare l'adozione in CI aziendali senza triggerare policy legali restrittive su copyleft (considerando anche che su una CLI eseguita come subprocesso, il file-level copyleft di `MPL-2.0` non impedirebbe comunque il wrapping SaaS esterno `[ASSUNZIONE NON VERIFICATA]`).
4. **Governance dei contributi: `DCO 1.1` (`Signed-off-by`) con regola `inbound=outbound`, senza CLA:**
   - Ogni commit richiede `Signed-off-by` verificato automaticamente sulle PR, con istruzioni chiare per i contributor occasionali. Nessun CLA.
5. **Guardrail CI obbligatori dal commit #1:**
   - Audit automatico delle licenze transitive con **`google/go-licenses/v2`** (`Apache-2.0`) e generazione/aggiornamento di `THIRD_PARTY_NOTICES` / `NOTICE` (adempimento Sezione 4(d) di `Apache-2.0` per eventuali dipendenze `Apache-2.0` dotate di `NOTICE`).
   - Scansione vulnerabilità Go con **`govulncheck`** (`BSD-3-Clause`) e build riproducibile `CGO_ENABLED=0`.

## Alternative Scartate
- **Rust:** scartato perché per un workload 100% I/O-bound (latenza API 10-300 ms), la complessità di async/lifetimes rallenta il singolo maintainer e restringe il bacino di contributor occasionali AppSec `[ASSUNZIONE NON VERIFICATA]`.
- **TypeScript / Python:** scartati per debolezza della distribuzione single-binary statica in CI backend eterogenee e per il costo di triage su dipendenze/ambienti (`npm`/`venv`).
- **`MPL-2.0` / `AGPL-3.0-only`:** scartate in quanto penalizzano l'adozione enterprise frictionless rispetto ad `Apache-2.0` `[ASSUNZIONE NON VERIFICATA]`.
- **CLA individuale:** scartato perché rallenta o blocca le PR di sviluppatori aziendali verso un maintainer singolo e segnala rischio di re-licensing unilaterale alla community.

## Conseguenze
- **Positive:** zero runtime esterni in CI; onboarding rapido per contributor Go/AppSec; approvazione legale immediata nei team aziendali; superficie Dependabot ridotta al minimo.
- **Negative:** il team/maintainer deve scrivere direttamente piccole utilità in Go puro (diff JSON, SARIF, proxy) invece di importare pacchetti terzi pesanti.

## Cosa Sacrifica
1. **Protezione copyleft contro fork proprietari o wrapper SaaS:** `Apache-2.0` consente a terzi o vendor commerciali di inglobare o forkare `tenantdiff` in prodotti chiusi senza restituire le modifiche.
2. **Possibilità di Dual-Licensing futuro sul codice della community:** l'adozione di `DCO 1.1` senza CLA rinuncia definitivamente al re-licensing commerciale unilaterale su contributi di terzi.
3. **Ergonomia linguistica su alberi JSON complessi:** Go stdlib è più verboso di Python o TypeScript nella manipolazione dinamica di JSON eterogenei.
4. **Integrazione *in-process* nativa nei test runner JS/Python:** un binario Go esterno comunica solo via HTTP o file `trace.jsonl`, non come libreria nativa importata dentro `pytest` o `vitest`.

## Fuori Perimetro v0.1 (Rinviato a v0.2+)
- Introduzione di `libopenapi`/`kin-openapi` (valutabile solo in v0.2 se il ritorno di adozione giustifica l'aumento delle dipendenze transitive).
- Pacchettizzazione di plugin esterni dinamici o runtime script embedded (WASM/Lua/JS).
