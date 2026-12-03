# Importing Browser & Playwright Captures via HAR 1.2 (`import-har`)

`tenantdiff import-har` lets you reuse existing browser E2E captures (Playwright `recordHar`, Chrome DevTools, Firefox Network export, mitmproxy) without running `tenantdiff record` inline.

---

## 1. Exporting a Clean HAR from Playwright or DevTools

### Playwright (TypeScript / JavaScript)
```ts
const context = await browser.newContext({
  recordHar: {
    path: 'tenant_a.har',
    urlFilter: '**/api/**',
    content: 'embed',
  },
});
// Execute functional Tenant A E2E actions against a persistent ephemeral target...
await context.close();
```

### Chrome / Firefox DevTools
1. Open **Network** -> check **Preserve log**.
2. Execute the user journey for `tenant_a` (and separately for `tenant_b` if capturing Twin-Trace).
3. Right-click requests -> **Save all as HAR with content**.

---

## 2. Converting HAR 1.2 to Redacted `trace.jsonl`

```bash
# Single-actor conversion filtered to target API host(s)
tenantdiff import-har \
  --in tenant_a.har \
  --out trace_a.jsonl \
  --actor tenant_a \
  --target-host api.staging.local \
  --summary-json

# Multi-tenant conversion using host-to-actor mapping and wildcard host filter
tenantdiff import-har \
  --in multi.har \
  --out trace_multi.jsonl \
  --target-host "*.api.local" \
  --actor-host-map "acme.api.local=tenant_a,globex.api.local=tenant_b"
```

Then run `tenantdiff check --strict`:

```bash
tenantdiff check \
  --config tenantdiff.yaml \
  --trace-a trace_a.jsonl \
  --trace-b trace_b.jsonl \
  --strict
```

---

## 3. Built-in Filtering, Privacy, and Teardown Caveats

- **Browser noise stripped automatically:** third-party telemetry hosts outside `--target-host`, static bundles (`.js`, `.css`, `.png`, `.svg`, `.woff*`, `.map`), CORS `OPTIONS` preflights, `/login`/`/oauth/*` auth chatter, binary base64 assets, HTML pages, and non-`2xx` entries (unless `--include-non2xx`).
- **Zero secrets written to disk:** `Authorization`, `Cookie`, `Set-Cookie`, CSRF headers, credential query parameters, JWT/PEM/provider tokens, and sensitive JSON body keys are scrubbed **in RAM** before writing `trace.jsonl` (`0600` file mode). Round-trip parsing with `--strict` produces `0` Secret-Tripwire errors.
- **Persistent fixtures required during replay:** if your Playwright suite deletes created resources in `afterEach` before `tenantdiff check` runs, `P_A1` will return `404` (`INCONCLUSIVE`). Keep fixtures alive until `tenantdiff check` completes (CI Step 1: capture HAR -> Step 2: `import-har` -> Step 3: `check` -> Step 4: teardown).
