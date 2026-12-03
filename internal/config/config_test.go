// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"strings"
	"testing"
)

func TestParseConfig_MinimalAOnlyWithCanaryAndVerifyURL(t *testing.T) {
	yamlData := `
schema_version: 1
target:
  base_url: http://127.0.0.1:8080
actors:
  tenant_a:
    tenant: acme
    role: admin
    verify_url: /api/v1/me
    auth:
      env:
        Authorization:
          var: TOKEN_A
          prefix: "Bearer "
  tenant_b:
    tenant: globex
    role: admin
    verify_url: /api/v1/me
    auth:
      acquire: ["python", "auth.py"]
canaries:
  tenant_a:
    - "canary-secret-acme-99"
    - name: billing_email
      value: "billing@acme.local"
      scope: private
`
	cfg, err := ParseConfig([]byte(yamlData))
	if err != nil {
		t.Fatalf("expected valid config, got %v", err)
	}
	if cfg.EffectiveMaxInconclusiveRatio() != DefaultMaxInconclusiveRatio {
		t.Fatalf("expected default ratio %.2f, got %.2f", DefaultMaxInconclusiveRatio, cfg.EffectiveMaxInconclusiveRatio())
	}
	if cfg.Policy.Baseline != DefaultBaselinePath {
		t.Fatalf("expected default baseline %q, got %q", DefaultBaselinePath, cfg.Policy.Baseline)
	}
	if cfg.Actors["tenant_b"].Auth.AcquireTimeoutSeconds != DefaultAcquireTimeoutSec {
		t.Fatalf("expected default acquire timeout %d, got %d", DefaultAcquireTimeoutSec, cfg.Actors["tenant_b"].Auth.AcquireTimeoutSeconds)
	}
	if cfg.Canaries["tenant_a"][0].Scope != "private" {
		t.Fatalf("expected default canary scope private, got %q", cfg.Canaries["tenant_a"][0].Scope)
	}

	err = cfg.ValidateRuntime(RuntimeOptions{
		HasTraceB: false,
		EnvLookup: func(k string) (string, bool) {
			if k == "TOKEN_A" {
				return "live-token", true
			}
			return "", false
		},
	})
	if err != nil {
		t.Fatalf("expected runtime validation to pass, got %v", err)
	}
}

func TestParseConfig_PureTwinTraceZeroCanariesValid(t *testing.T) {
	yamlData := `
schema_version: 1
target:
  base_url: http://localhost:3000
actors:
  tenant_a:
    tenant: acme
    auth:
      env:
        Cookie:
          var: COOKIE_A
  tenant_b:
    tenant: globex
    auth:
      env:
        Cookie:
          var: COOKIE_B
`
	cfg, err := ParseConfig([]byte(yamlData))
	if err != nil {
		t.Fatalf("unexpected static error: %v", err)
	}

	// Without Trace_B -> must reject BOTH missing canary anchor AND missing verify_url.
	err = cfg.ValidateRuntime(RuntimeOptions{HasTraceB: false})
	if !HasCode(err, ErrCodeInsufficientOracleInput) {
		t.Fatalf("expected %s, got %v", ErrCodeInsufficientOracleInput, err)
	}
	if !HasCode(err, ErrCodeMissingVerifyURL) {
		t.Fatalf("expected %s, got %v", ErrCodeMissingVerifyURL, err)
	}

	// With Trace_B -> 0 declared canaries and inferred verify_url is VALID (Gate 2 Correction #1).
	if err := cfg.ValidateRuntime(RuntimeOptions{HasTraceB: true}); err != nil {
		t.Fatalf("expected pure Twin-Trace with 0 canaries to be valid, got %v", err)
	}
}

func TestParseConfig_RejectsV02Fields(t *testing.T) {
	cases := []struct {
		name  string
		yaml  string
		field string
	}{
		{
			name: "target.openapi",
			yaml: `
schema_version: 1
target:
  base_url: http://127.0.0.1:8080
  openapi: ./openapi.yaml
actors:
  a: { tenant: a, auth: { env: { Authorization: { var: A } } } }
  b: { tenant: b, auth: { env: { Authorization: { var: B } } } }
`,
			field: "target.openapi",
		},
		{
			name: "profiles",
			yaml: `
schema_version: 1
target:
  base_url: http://127.0.0.1:8080
actors:
  a: { tenant: a, auth: { env: { Authorization: { var: A } } } }
  b: { tenant: b, auth: { env: { Authorization: { var: B } } } }
profiles:
  custom:
    budget_seconds: 120
`,
			field: "profiles",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseConfig([]byte(tc.yaml))
			if !HasCode(err, ErrCodeV02FieldRejected) {
				t.Fatalf("expected %s, got %v", ErrCodeV02FieldRejected, err)
			}
			if !strings.Contains(err.Error(), tc.field) {
				t.Fatalf("expected error to mention %q, got %v", tc.field, err)
			}
		})
	}
}

func TestParseConfig_V02AuthRefreshSessionAndCSRF(t *testing.T) {
	cfg, err := ParseConfig([]byte(`
schema_version: 1
target:
  base_url: http://127.0.0.1:8080
actors:
  a:
    tenant: acme
    auth:
      env: { Cookie: { var: COOKIE_A } }
      refresh: ["python", "refresh.py"]
      session_mode: cookie_jar
      csrf:
        cookie_name: csrftoken
        header_name: X-CSRF-Token
        bootstrap_url: /api/csrf
  b:
    tenant: globex
    auth:
      env: { Cookie: { var: COOKIE_B } }
`))
	if err != nil {
		t.Fatalf("expected valid v0.2 auth config, got %v", err)
	}
	a := cfg.Actors["a"]
	if a.Auth.RefreshTimeoutSeconds != DefaultAcquireTimeoutSec || a.Auth.MaxRefreshes != DefaultMaxRefreshes || a.Auth.SessionMode != "cookie_jar" || a.Auth.CSRF == nil {
		t.Fatalf("unexpected v0.2 auth defaults: %+v", a.Auth)
	}

	if _, err := ParseConfig([]byte(`
schema_version: 1
target: { base_url: http://127.0.0.1:8080 }
actors:
  a:
    tenant: acme
    auth:
      env: { Cookie: { var: A } }
      session_mode: stateless
      csrf: { cookie_name: c, header_name: X-CSRF }
  b: { tenant: globex, auth: { env: { Cookie: { var: B } } } }
`)); !HasCode(err, ErrCodeSchemaInvalid) {
		t.Fatalf("expected schema error for stateless+csrf, got %v", err)
	}
}

func TestParseConfig_RejectsUnknownKeysAndSecretsInContext(t *testing.T) {
	unknownKeyYAML := `
schema_version: 1
target:
  base_url: http://127.0.0.1:8080
actors:
  a: { tenant: a, auth: { env: { Authorization: { var: A } } } }
  b: { tenant: b, auth: { env: { Authorization: { var: B } } } }
unexpected_block: true
`
	if _, err := ParseConfig([]byte(unknownKeyYAML)); !HasCode(err, ErrCodeSchemaInvalid) {
		t.Fatalf("expected %s for unknown key, got %v", ErrCodeSchemaInvalid, err)
	}

	secretInContextYAML := `
schema_version: 1
target:
  base_url: http://127.0.0.1:8080
actors:
  a:
    tenant: a
    context:
      Authorization: "Bearer raw-secret"
    auth:
      env:
        X-API-Key: { var: A }
  b: { tenant: b, auth: { env: { X-API-Key: { var: B } } } }
`
	if _, err := ParseConfig([]byte(secretInContextYAML)); !HasCode(err, ErrCodeSecretInConfig) {
		t.Fatalf("expected %s, got %v", ErrCodeSecretInConfig, err)
	}
}

func TestValidateRuntime_VerifyURLAndMutationsGuards(t *testing.T) {
	baseYAML := `
schema_version: 1
target:
  base_url: https://staging.example.com
  ephemeral: false
actors:
  tenant_a:
    tenant: acme
    auth:
      env: { Authorization: { var: TOK_A } }
  tenant_b:
    tenant: globex
    auth:
      env: { Authorization: { var: TOK_B } }
canaries:
  tenant_a: ["canary-acme-123"]
`
	cfg, err := ParseConfig([]byte(baseYAML))
	if err != nil {
		t.Fatalf("unexpected static error: %v", err)
	}

	// Missing verify_url without Trace_B -> exit 2 unless --allow-unverified-auth.
	err = cfg.ValidateRuntime(RuntimeOptions{HasTraceB: false})
	if !HasCode(err, ErrCodeMissingVerifyURL) {
		t.Fatalf("expected %s, got %v", ErrCodeMissingVerifyURL, err)
	}
	if err := cfg.ValidateRuntime(RuntimeOptions{HasTraceB: false, AllowUnverifiedAuth: true}); err != nil {
		t.Fatalf("expected --allow-unverified-auth to allow missing verify_url, got %v", err)
	}

	// --allow-mutations without Trace_B -> MUTATIONS_REQUIRE_TRACE_B.
	err = cfg.ValidateRuntime(RuntimeOptions{HasTraceB: false, AllowMutations: true, AllowUnverifiedAuth: true})
	if !HasCode(err, ErrCodeMutationsRequireTraceB) {
		t.Fatalf("expected %s, got %v", ErrCodeMutationsRequireTraceB, err)
	}

	// --allow-mutations on remote non-ephemeral target -> MUTATIONS_UNSAFE_TARGET.
	err = cfg.ValidateRuntime(RuntimeOptions{HasTraceB: true, AllowMutations: true})
	if !HasCode(err, ErrCodeMutationsUnsafeTarget) {
		t.Fatalf("expected %s, got %v", ErrCodeMutationsUnsafeTarget, err)
	}

	// Loopback override makes --allow-mutations valid; missing env var triggers MISSING_AUTH_ENV.
	err = cfg.ValidateRuntime(RuntimeOptions{
		HasTraceB:       true,
		AllowMutations:  true,
		BaseURLOverride: "http://127.0.0.1:8080",
		EnvLookup:       func(string) (string, bool) { return "", false },
	})
	if !HasCode(err, ErrCodeMissingAuthEnv) {
		t.Fatalf("expected %s, got %v", ErrCodeMissingAuthEnv, err)
	}
	err = cfg.ValidateRuntime(RuntimeOptions{
		HasTraceB:       true,
		AllowMutations:  true,
		BaseURLOverride: "http://127.0.0.1:8080",
		EnvLookup:       func(string) (string, bool) { return "secret-val", true },
	})
	if err != nil {
		t.Fatalf("expected valid runtime options, got %v", err)
	}
}

func TestParseConfig_ShortCanaryAndReservedAnonymous(t *testing.T) {
	yamlData := `
schema_version: 1
target:
  base_url: http://127.0.0.1:8080
actors:
  anonymous:
    tenant: anon
    auth: { env: { X-Test: { var: A } } }
  tenant_a:
    tenant: acme
    auth: { env: { X-Test: { var: B } } }
canaries:
  tenant_a: ["short"]
`
	_, err := ParseConfig([]byte(yamlData))
	if !HasCode(err, ErrCodeSchemaInvalid) {
		t.Fatalf("expected %s, got %v", ErrCodeSchemaInvalid, err)
	}
}

func TestParseConfig_TenantContextNamedSlots(t *testing.T) {
	validYAML := `
schema_version: 1
target:
  base_url: http://127.0.0.1:8080
actors:
  tenant_a:
    tenant: acme
    verify_url: /api/me
    auth: { env: { Authorization: { var: TOK_A } } }
  tenant_b:
    tenant: globex
    verify_url: /api/me
    auth: { env: { Authorization: { var: TOK_B } } }
tenant_context:
  headers: ["X-Tenant-ID"]
  query_keys: ["org"]
  path_slots: ["org_slug"]
  values:
    org_id:
      tenant_a: "org-acme"
      tenant_b: "org-globex"
    org_slug:
      tenant_a: "acme"
      tenant_b: "globex"
canaries:
  tenant_a: ["canary-acme-123"]
`
	cfg, err := ParseConfig([]byte(validYAML))
	if err != nil {
		t.Fatalf("expected valid named-slot config, got %v", err)
	}
	if got := cfg.TenantContext.Values["org_id"]["tenant_a"]; got != "org-acme" {
		t.Fatalf("expected org_id.tenant_a=org-acme, got %q", got)
	}

	invalidCases := []struct {
		name string
		yaml string
	}{
		{
			name: "unknown_actor_in_slot",
			yaml: `
schema_version: 1
target: { base_url: http://127.0.0.1:8080 }
actors:
  tenant_a: { tenant: acme, auth: { env: { Authorization: { var: A } } } }
  tenant_b: { tenant: globex, auth: { env: { Authorization: { var: B } } } }
tenant_context:
  values:
    org_id:
      tenant_c: "org-other"
`,
		},
		{
			name: "empty_value_in_slot",
			yaml: `
schema_version: 1
target: { base_url: http://127.0.0.1:8080 }
actors:
  tenant_a: { tenant: acme, auth: { env: { Authorization: { var: A } } } }
  tenant_b: { tenant: globex, auth: { env: { Authorization: { var: B } } } }
tenant_context:
  values:
    org_id:
      tenant_a: "   "
`,
		},
		{
			name: "empty_slot_map",
			yaml: `
schema_version: 1
target: { base_url: http://127.0.0.1:8080 }
actors:
  tenant_a: { tenant: acme, auth: { env: { Authorization: { var: A } } } }
  tenant_b: { tenant: globex, auth: { env: { Authorization: { var: B } } } }
tenant_context:
  values:
    org_id: {}
`,
		},
		{
			name: "legacy_list_syntax_rejected",
			yaml: `
schema_version: 1
target: { base_url: http://127.0.0.1:8080 }
actors:
  tenant_a: { tenant: acme, auth: { env: { Authorization: { var: A } } } }
  tenant_b: { tenant: globex, auth: { env: { Authorization: { var: B } } } }
tenant_context:
  values:
    tenant_a: ["org-acme"]
`,
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseConfig([]byte(tc.yaml)); !HasCode(err, ErrCodeSchemaInvalid) {
				t.Fatalf("expected %s, got %v", ErrCodeSchemaInvalid, err)
			}
		})
	}
}

func TestConfig_MutationsFKFieldsAndBaselineLifecycle(t *testing.T) {
	validYAML := `
schema_version: 1
target: { base_url: http://127.0.0.1:8080 }
actors:
  tenant_a: { tenant: acme, auth: { env: { Authorization: { var: A } } } }
  tenant_b: { tenant: globex, auth: { env: { Authorization: { var: B } } } }
mutations:
  fk_fields: ["author_id", "workspace_id"]
`
	cfg, err := ParseConfig([]byte(validYAML))
	if err != nil {
		t.Fatalf("expected valid mutations.fk_fields config, got %v", err)
	}
	if len(cfg.Mutations.FKFields) != 2 || cfg.Mutations.FKFields[0] != "author_id" {
		t.Fatalf("unexpected fk_fields: %+v", cfg.Mutations.FKFields)
	}

	invalidYAML := strings.Replace(validYAML, `"author_id", "workspace_id"`, `"author_id", "   "`, 1)
	if _, err := ParseConfig([]byte(invalidYAML)); !HasCode(err, ErrCodeSchemaInvalid) {
		t.Fatalf("expected %s on empty fk_fields item, got %v", ErrCodeSchemaInvalid, err)
	}

	fp1 := ComputeBaselineFingerprint("TD001", "GET", "/api/items/{id}", "tenant_a", "tenant_b", "native_context", []string{"$.id"})
	fp2 := ComputeBaselineFingerprint("TD006", "PATCH", "/presets/{id}", "tenant_a", "tenant_b", "native_context", []string{"$.data.user"})
	b := &Baseline{
		SchemaVersion: SupportedSchemaVersion,
		Entries: []BaselineEntry{
			{
				Fingerprint: fp1, RuleID: "TD001", Method: "GET", RouteTemplate: "/api/items/{id}",
				SourceActor: "tenant_a", ProbeActor: "tenant_b", ProbeContextMode: "native_context",
				LeakedFields: []string{"$.id"}, Reason: "accepted shared reference", CreatedAt: "2026-01-01T00:00:00Z",
			},
			{
				Fingerprint: fp2, RuleID: "TD006", Method: "PATCH", RouteTemplate: "/presets/{id}",
				SourceActor: "tenant_a", ProbeActor: "tenant_b", ProbeContextMode: "native_context",
				LeakedFields: []string{"$.data.user"}, Reason: "legacy false positive fixed later", CreatedAt: "2026-01-01T00:00:00Z",
			},
		},
	}
	outPath := t.TempDir() + "/baseline.json"
	if err := WriteBaseline(outPath, b); err != nil {
		t.Fatalf("WriteBaseline failed: %v", err)
	}
	loaded, err := LoadBaseline(outPath)
	if err != nil {
		t.Fatalf("LoadBaseline failed: %v", err)
	}
	active := map[string]struct{}{fp2: {}}
	matched, stale := VerifyBaseline(loaded, active)
	if len(matched) != 1 || matched[0].Fingerprint != fp2 || len(stale) != 1 || stale[0].Fingerprint != fp1 {
		t.Fatalf("unexpected VerifyBaseline result matched=%+v stale=%+v", matched, stale)
	}
	pruned, removed := PruneBaseline(loaded, active)
	if removed != 1 || len(pruned.Entries) != 1 || pruned.Entries[0].Fingerprint != fp2 {
		t.Fatalf("unexpected PruneBaseline result removed=%d entries=%+v", removed, pruned.Entries)
	}
	if _, ok := pruned.Lookup(fp2); !ok {
		t.Fatalf("expected lookup index preserved on pruned baseline")
	}
}
