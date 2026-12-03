# Authentication, Mid-Flight Refresh, and Stateful Cookie/CSRF Sessions

`tenantdiff` keeps all credentials strictly in RAM and never writes tokens, cookies, or CSRF secrets to disk or reports.

---

## Pattern 1: Static Environment Credentials (Default `stateless`)

Ideal when bearer tokens or API keys outlive the `tenantdiff check` budget (`90s` in `pr-gate`).

```yaml
actors:
  tenant_a:
    tenant: acme
    verify_url: /api/me
    auth:
      env:
        Authorization:
          var: TENANT_A_TOKEN
          prefix: "Bearer "
```

---

## Pattern 2: Short-Lived OAuth2 / JWT with Single-Flight `auth.refresh` (`v0.2.0`)

When tokens expire mid-run or your auth provider enforces **Refresh Token Reuse Detection** (one-time-use refresh tokens), configure `auth.refresh`:

```yaml
actors:
  tenant_a:
    tenant: acme
    verify_url: /api/me
    auth:
      acquire: ["python3", "./scripts/oauth_hook.py"]
      acquire_timeout_seconds: 15
      refresh: ["python3", "./scripts/oauth_hook.py"]
      refresh_timeout_seconds: 15
      max_refreshes: 3
```

### How Single-Flight + Epoch Versioning Works
1. Concurrent workers attach the current `epoch` credentials (`0`).
2. If 8 parallel workers simultaneously hit HTTP `401` on `epoch 0`, **only 1 leader worker** executes `auth.refresh` (stdin JSON `{"schema_version":"1.0","op":"refresh","actor_slot":"tenant_a","target":"..."}`).
3. The remaining workers wait on an in-memory channel, receive `epoch 1` once the leader finishes, and retry **once** with the new token without re-calling `refresh`.
4. If `auth.refresh` fails or exceeds `max_refreshes`, the Auth Circuit Breaker aborts immediately with `AUTH_BROKEN` (`exit 2`).

---

## Pattern 3: Rotating Session Cookies + Double-Submit CSRF (`v0.2.0`)

For applications requiring per-actor cookie rotation and `X-CSRF-Token` headers backed by a CSRF cookie, enable `session_mode: cookie_jar`:

```yaml
actors:
  tenant_b:
    tenant: globex
    verify_url: /api/me
    auth:
      env:
        Cookie:
          var: TENANT_B_COOKIE
      session_mode: cookie_jar
      csrf:
        cookie_name: csrftoken
        header_name: X-CSRF-Token
        bootstrap_url: /api/csrf
```

- **Strict actor isolation:** `http.Client.Jar` always stays `nil`. Each actor holds a private cookie map in RAM so Tenant B probes never inherit Tenant A's `Set-Cookie` headers.
- **`bootstrap_url` (optional):** runs once before pre-flight to seed initial CSRF cookies.
- **Rotation:** any `Set-Cookie` received during replay updates that actor's cookie jar and CSRF header automatically (honoring `Max-Age < 0` deletions).
