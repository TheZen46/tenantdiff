# ADR-001: Architettura Core Stateless, Allineamento Non-Posizionale Twin-Trace e Pruning Hybrid-Swap

## Stato
Approvato (Gate 2 / Gate 3 / Fase 4: congelato per v0.1).

## Contesto
`tenantdiff` deve rilevare in CI/CD vulnerabilità reali di isolamento autorizzativo multi-tenant (BOLA/IDOR in lettura, Hybrid-Swap gerarchico, leakage parziale di campi, Unauthenticated BOLA, BFLA e mutazioni GET-paired sperimentali) senza dipendere da specifiche OpenAPI obbligatorie, senza introdurre un server di controllo persistente e rispettando un budget di replay inferiore a `90s` nel profilo `pr-gate`.

Le suite E2E e di integrazione reali eseguono chiamate concorrenti, polling ripetuti e paginazioni con cardinalità diversa fra Tenant A e Tenant B: un allineamento posizionale o una permutazione cartesiana dei parametri di path esploderebbero per latenza e falsi disallineamenti. Inoltre, al Giorno 1 molti team dispongono di test automatizzati per un solo tenant (`Trace_A`), mentre il secondo tenant (`Trace_B`) arriva in una fase di adozione successiva.

## Decisione
1. **Motore Go stateless su input canonico `trace.jsonl`:** tutto il core analitico è contenuto in un singolo binario stateless che consuma tracce redatte `trace.jsonl` (nessun database interno, nessuna dashboard web, nessun stato persistente tra run).
2. **`Trace_B` consigliato ma opzionale al Giorno 1 (con vincoli di integrità espliciti):**
   - Se è presente solo `Trace_A`, tutte le rotte entrano in **Corsia 3 (A-Only / BFLA)** e richiedono almeno un valore nel **Canary Contract** esplicito per poter promuovere un finding a `CONFIRMED`.
   - In assenza di `Trace_B`: (a) `verify_url` è **obbligatorio** in `tenantdiff.yaml` (`exit 2` se mancante, salvo flag `--allow-unverified-auth`); (b) `--allow-mutations` termina con `exit 2` (manca `R_B` per il controllo mutazioni); (c) Hybrid-Swap è attivo **solo** se `tenant_context` è dichiarato esplicitamente in `tenantdiff.yaml`.
   - Se è presente anche `Trace_B` (**Modalità Twin-Trace**), il motore sblocca l'allineamento non-posizionale, la costruzione automatica della baseline condivisa (`V_shared`), il rilevamento della collisione di proprietà di B (`OWN_RESOURCE_COLLISION`) e il vettore **Hybrid-Swap**.
3. **Allineamento non-posizionale deterministico (senza euristiche fragili in v0.1):**
   - *Fase 1 (Sanitizzazione e firma):* scarto di `OPTIONS`, asset statici, endpoint auth standard, risposte non-`2xx` e payload non-JSON (`SKIPPED_POLICY`); collasso dei retry/polling ripetuti sullo stesso target all'ultima risposta `2xx`.
   - *Fase 2 (Induzione Route Template deterministica):* precedenza assoluta a `route_hint` se presente in `trace.jsonl`; altrimenti normalizzazione deterministica su pattern ID non ambigui (interi positivi, UUID, ULID, stringhe hex `>= 16` char -> `{id}`) combinata, in presenza di `Trace_B`, con **Exact-First Literal Intersection** per bloccare rotte letterali condivise o alias (`/plans`, `/me`, `/users/settings`).
   - *Fase 3 (Deduplicazione stretta `K=1` canary-aware):* in `pr-gate` si seleziona rigorosamente `K = 1` istanza per template dando priorità alle risposte che contengono canary dichiarati di A (poi a quelle accoppiate con `R_B` non vuota o con `GET`+mutazione accoppiata); in `nightly-deep` il campionamento è un `K = N` fisso configurabile (nessuna euristica di paginazione a 2 rappresentanti in v0.1).
   - *Fase 4 (Instradamento su 3 corsie):* **Corsia 1 (Twin-Matched)** per rotte parametrizzate presenti in A e B; **Corsia 2 (Shared/Alias Literal)** per rotte letterali identiche; **Corsia 3 (A-Only/BFLA)** per rotte presenti solo in `Trace_A` o quando `Trace_B` manca.
4. **Hybrid-Swap deterministico `O(1)` via `tenant_context` esplicito:**
   - La dichiarazione esplicita di `tenant_context` in `tenantdiff.yaml` (header `Host`, `X-Tenant-ID`, parametri/ID di tenant) è l'**unico** meccanismo attivo in v0.1 (`O(1)`): genera un singolo swap deterministico sostituendo il contesto/padre di A con quello di B e mantenendo l'ID foglia di A.
   - L'auto-discovery Twin-Trace `O(L)` e la fusione Trie con Jaccard `Shape >= 0.70` sono rimosse dallo scope v0.1 e spostate a v0.2+ (taglio Fase 4 anti-overengineering).
   - In `pr-gate`, al primo verdetto `CONFIRMED` su una route template, la cascata per quella rotta esegue short-circuit (salvo in `nightly-deep`).
5. **Chiarimento esplicito sul budget `<90s` (Gate 3):** la soglia `<90s` misura **esclusivamente** il runtime di `tenantdiff check` in `pr-gate`, e non include l'overhead lato suite utente per catturare `Trace_A` ed eventualmente `Trace_B` (per PR lente si raccomanda `Trace_A + Canary` o smoke suite dedicate, lasciando Twin-Trace completo a smoke suite veloci o `nightly-deep`).

## Alternative Scartate
- **Allineamento posizionale / Sequence Alignment:** scartato perché chiamate parallele di browser/client, polling e retry rompono l'ordine temporale.
- **Joint Prefix-Trie con soglia Jaccard `0.70` e Auto-Discovery Hybrid-Swap `O(L)` in v0.1:** scartate in Fase 4 perché introdurrebbero euristiche non calibrate su API reali (`[ASSUNZIONE NON VERIFICATA]`) al posto di `route_hint` + `tenant_context` espliciti.
- **Reverse Proxy inline bloccante su suite E2E con Pre-Execution Hold:** scartato in v0.1 per latenza 2x-4x sui runner E2E e collisioni di stato tra test.
- **OpenAPI Spec obbligatoria per normalizzazione e generazione richieste:** scartata in v0.1 perché genera dipendenze transitive extra e molte API reali non hanno spec aggiornate `[ASSUNZIONE NON VERIFICATA]`.

## Conseguenze
- **Positive:** architettura snella, deterministica e priva di soglie Trie/entropia arbitrarie sul routing; insensibilità a polling e retry; adozione immediata al Giorno 1 anche con sola `Trace_A` (con `verify_url` esplicito); copertura deterministica dei BOLA gerarchici via `tenant_context`.
- **Negative:** slug alfanumerici arbitrari (`/orgs/acme/projects/alpha`) senza `route_hint` né `tenant_context` non collassano in un unico template e consumano più budget di replay.

## Cosa Sacrifica
1. **Bug condizionali su singole istanze e cursori pagina 2 in `pr-gate`:** il campionamento stretto `K = 1` per route template sacrifica bug dipendenti dallo stato del record (es. `ARCHIVED` vs `DRAFT`) o dal cursore di pagina 2, rinviandoli a `nightly-deep`.
2. **Magic zero-config su slug arbitrari e Hybrid-Swap implicito:** rinuncia all'inferenza automatica `O(L)` e al Prefix-Trie Jaccard in favore di `route_hint` e `tenant_context` espliciti.
3. **BFLA zero-config su rotte A-Only:** senza `Trace_B` o senza canary/`admin_only` dichiarati, le rotte A-Only non possono promuovere a `CONFIRMED` (`exit 1`) e degradano a `SUSPECTED` (`exit 0`).
4. **Cattura doppia lato suite utente per Twin-Trace:** ottenere `Trace_A` e `Trace_B` aggiunge un overhead separato lato CI esterno al budget `<90s` di `tenantdiff check`.

## Fuori Perimetro v0.1 (Rinviato a v0.2+)
- Joint Prefix-Trie con soglia `Response Shape Signature` Jaccard e Auto-Discovery Hybrid-Swap `O(L)`.
- Cap paginazione intelligente a `2` rappresentanti con cursore opaco.
- Parser OpenAPI 3.x (`target.openapi`) per normalizzazione rotte e metrica di copertura.
- GraphQL AST, alias, fragment, batching e partial resolution (`data` + `errors`).
- Proxy inline sincrono con branch-cloning o snapshot CoW del database.
