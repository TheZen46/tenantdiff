# Guida Operativa: GitHub Actions CI & SARIF 2.1.0 Code Scanning

Questa guida mostra come integrare `tenantdiff` nelle pipeline PR e Nightly tramite la Composite Action ufficiale [`action.yml`](../../action.yml).

---

## 1. Workflow PR Gate (`read-only` + SARIF 2.1.0)

```yaml
name: TenantDiff Authorization Gate

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  tenantdiff-pr:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      # 1. Avvia la tua app effimera + seed + registra trace_a.jsonl / trace_b.jsonl
      #    (oppure genera trace_*.jsonl con `tenantdiff import-har` / test in-process)

      - name: Run tenantdiff differential check
        id: td
        uses: TheZen46/tenantdiff@v0.2.0
        with:
          version: "v0.2.0"
          config: "tenantdiff.yaml"
          trace-a: "artifacts/trace_a.jsonl"
          trace-b: "artifacts/trace_b.jsonl"
          profile: "pr-gate"
          baseline: "tenantdiff.baseline.json"
          sarif-out: "tenantdiff.sarif"
          sarif-min-severity: "confirmed"
        env:
          TENANT_A_TOKEN: ${{ secrets.CI_SEED_TOKEN_A }}
          TENANT_B_TOKEN: ${{ secrets.CI_SEED_TOKEN_B }}

      - name: Upload SARIF to GitHub Code Scanning
        if: always() && hashFiles('tenantdiff.sarif') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ steps.td.outputs.sarif-path }}
```

---

## 2. Verifica Integrità & Sicurezza della Action

- **Verifica SHA-256 obbligatoria:** quando `version` è un tag release (`v*`), la Composite Action scarica `checksums.txt` dal GitHub Release e verifica l'archivio `.tar.gz` tramite `sha256sum -c` prima dell'estrazione.
- **Build locale da sorgente (`version: "source"`):** utile su branch di sviluppo o `pull_request` su fork controllati che compilano `tenantdiff` con Go direttamente da `${GITHUB_ACTION_PATH}`.
- **Mascheramento automatico in CI:** quando `CI=true` o `GITHUB_ACTIONS=true` sono presenti, `tenantdiff check` attiva automaticamente la modalità `redaction=ci-strict` (maschera tutti gli scalari foglia in terminale/JSON e blocca eventuali credenziali trovate nelle tracce dal Secret-Tripwire con `exit 2`).
- **SARIF `partialFingerprints` stabili:** ogni alert è ancorato a `tenantdiff.yaml:1`, mentre `partialFingerprints["tenantdiff/v1"]` è calcolato solo su `(method, route_template, rule_id:context_mode, actor_pair)` così GitHub Code Scanning non fonde alert su rotte differenti.

---

## 3. Nightly Deep (`--allow-mutations`) su Ambiente Effimero

Per abilitare mutazioni `PUT`/`PATCH`/`DELETE`, sub-azioni `POST`, polling asincrono `--async-wait` e `TD006` FK-Injection su un container effimero Docker/Compose:
1. Passa `profile: "nightly-deep"` e `allow-mutations: "true"`.
2. Assicurati che `trace-b` sia presente e che `target.base_url` sia loopback o `target.ephemeral: true`.
3. Per ridurre il rumore di triage periodici è possibile leggere gli output `exit-code` (`0`/`1`/`2`), `confirmed-count` e `sarif-path`.
