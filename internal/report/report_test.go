// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/TheZen46/tenantdiff/internal/config"
	"github.com/TheZen46/tenantdiff/internal/oracle"
)

func sampleConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg, err := config.ParseConfig([]byte(`
schema_version: 1
target:
  base_url: "http://127.0.0.1:8080"
actors:
  tenant_a:
    tenant: "acme"
    context:
      X-Tenant-ID: "org-acme"
    auth:
      env:
        Authorization:
          var: "TENANT_A_TOKEN"
          prefix: "Bearer "
  tenant_b:
    tenant: "globex"
    context:
      X-Tenant-ID: "org-globex"
      X-Note: "team's sandbox"
    auth:
      env:
        Authorization:
          var: "TENANT_B_TOKEN"
          prefix: "Bearer "
  service_c:
    tenant: "initech"
    auth:
      acquire: ["./auth-helper"]
canaries:
  tenant_a:
    - name: invoice_billing_canary
      value: "CANARY_SECRET_NEVER_PRINT_9911"
`))
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}
	return cfg
}

func sampleRunResult() oracle.RunResult {
	return oracle.RunResult{
		ExitCode:   1,
		Verdict:    "FAIL",
		Degraded:   true,
		DurationMs: 142,
		IntegrityErrors: []oracle.IntegrityError{
			{Code: "COVERAGE_DEGRADED", Message: "unverified_ratio=0.25 exceeded 0.20"},
		},
		CanaryAudit: oracle.CanaryAuditResult{
			DeclaredCount: 1,
			MatchedCount:  1,
			MatchedNames:  []string{"invoice_billing_canary"},
			Passed:        true,
		},
		Balance: oracle.CoverageBalance{
			TotalUniqueRoutes: 8,
			Evaluated:         4,
			Confirmed:         1,
			Suspected:         1,
			Pass:              1,
			Baselined:         1,
			Inconclusive:      1,
			SkippedBudget:     0,
			SkippedEmpty:      1,
			SkippedUnpaired:   1,
			SkippedPolicy:     1,
			UnverifiedRatio:   0.2,
		},
		Findings: []oracle.Finding{
			// Deliberately place SUSPECTED before CONFIRMED to verify priority sorting.
			{
				Status:        oracle.StatusSuspected,
				RuleID:        oracle.RuleBOLAPartialLeak,
				Fingerprint:   "tdv1:22222222222222222222222222222222",
				Method:        "GET",
				RouteTemplate: "/api/docs/{id}",
				SourceActor:   "tenant_a",
				ProbeActor:    "tenant_b",
				Evidence: oracle.SanitizedEvidence{
					RuleID:           oracle.RuleBOLAPartialLeak,
					Reason:           "c2-prose-downgraded",
					LeakedFields:     []string{"body", "f2", "f3", "f4", "f5", "f6", "f7", "f8"},
					ProbeStatusCode:  200,
					A1StatusCode:     200,
					SanitizedMethod:  "GET",
					SanitizedPath:    "/api/docs/10",
					ProbeContextMode: "native_context",
					VectorKind:       "pure_foreign",
				},
			},
			{
				Status:        oracle.StatusConfirmed,
				RuleID:        oracle.RuleBOLARead,
				Fingerprint:   "tdv1:11111111111111111111111111111111",
				Method:        "GET",
				RouteTemplate: "/api/invoices/{id}",
				SourceActor:   "tenant_a",
				ProbeActor:    "tenant_b",
				TestName:      "TestGetInvoice",
				Evidence: oracle.SanitizedEvidence{
					RuleID:           oracle.RuleBOLARead,
					ConfirmBasis:     oracle.BasisCanaryC1,
					Reason:           "canary-hit",
					LeakedFields:     []string{"billing_note"},
					CanaryNames:      []string{"invoice_billing_canary"},
					ProbeStatusCode:  200,
					A1StatusCode:     200,
					SanitizedMethod:  "GET",
					SanitizedPath:    "/api/invoices/55",
					SanitizedQuery:   "token=[REDACTED]&view=full",
					ProbeContextMode: "native_context",
					VectorKind:       "pure_foreign",
				},
			},
			{
				Status:        oracle.StatusBaselined,
				Fingerprint:   "tdv1:33333333333333333333333333333333",
				Method:        "GET",
				RouteTemplate: "/api/profile",
				SourceActor:   "tenant_a",
				ProbeActor:    "tenant_b",
			},
		},
	}
}

func TestRenderTerminal_ExecutiveSummaryAndClosedBalance(t *testing.T) {
	cfg := sampleConfig(t)
	res := sampleRunResult()
	var buf bytes.Buffer
	if err := RenderTerminal(&buf, res, Options{
		Profile:     "pr-gate",
		Mode:        "read-only",
		ToolVersion: "0.1.0-test",
		BaseURL:     "http://127.0.0.1:8080",
		Config:      cfg,
	}); err != nil {
		t.Fatalf("RenderTerminal failed: %v", err)
	}
	out := buf.String()

	confirmedIdx := strings.Index(out, "[CONFIRMED] TD001 (BOLA_READ, CWE-639)")
	suspectedIdx := strings.Index(out, "[SUSPECTED] TD002 (BOLA_PARTIAL_LEAK, CWE-200)")
	if confirmedIdx < 0 || suspectedIdx < 0 || confirmedIdx > suspectedIdx {
		t.Fatalf("expected CONFIRMED before SUSPECTED in output:\n%s", out)
	}
	for _, want := range []string{
		"tenantdiff 0.1.0-test | verdict=FAIL exit=1 profile=pr-gate mode=read-only degraded=true duration=142ms",
		"canaries: invoice_billing_canary",
		"leaked_fields: body, f2, f3, f4, f5, f6 (+2 more)",
		"Baselined findings: 1",
		"[INTEGRITY_ERROR] COVERAGE_DEGRADED",
		"canary_audit: matched=1/1 passed=true",
		"Coverage Balance (total=8, 100% accounted):",
		"evaluated=4 (CONFIRMED=1 SUSPECTED=1 PASS=1 BASELINED=1)",
		"unverified: INCONCLUSIVE=1 SKIPPED_BUDGET=0 (unverified_ratio=20.0%)",
		"excluded:   SKIPPED_EMPTY=1 SKIPPED_UNPAIRED=1 SKIPPED_POLICY=1",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in terminal output:\n%s", want, out)
		}
	}
}

func TestRenderJSON_SchemaV1AndDeterminism(t *testing.T) {
	cfg := sampleConfig(t)
	res := sampleRunResult()
	opts := Options{
		Profile:     "nightly-deep",
		Mode:        "read-only",
		ToolVersion: "0.1.0-test",
		BaseURL:     "http://127.0.0.1:8080",
		Config:      cfg,
	}
	var b1, b2 bytes.Buffer
	if err := RenderJSON(&b1, res, opts); err != nil {
		t.Fatalf("RenderJSON #1 failed: %v", err)
	}
	if err := RenderJSON(&b2, res, opts); err != nil {
		t.Fatalf("RenderJSON #2 failed: %v", err)
	}
	if b1.String() != b2.String() {
		t.Fatalf("expected deterministic JSON output across runs")
	}

	var doc JSONDocument
	if err := json.Unmarshal(b1.Bytes(), &doc); err != nil {
		t.Fatalf("invalid JSON document: %v", err)
	}
	if doc.SchemaVersion != JSONSchemaVersion || doc.Result.ExitCode != 1 || doc.Result.Balance.SkippedEmpty != 1 {
		t.Fatalf("unexpected JSON metadata: %+v", doc)
	}
	if len(doc.PoCs) != 2 || doc.PoCs["tdv1:11111111111111111111111111111111"] == "" {
		t.Fatalf("expected PoCs map keyed by fingerprint, got %+v", doc.PoCs)
	}
	if doc.Result.Findings[0].Status != oracle.StatusConfirmed {
		t.Fatalf("expected CONFIRMED sorted first in JSON findings, got %+v", doc.Result.Findings)
	}
}

func TestBuildSanitizedCurlPoC_AuthModesAndHost(t *testing.T) {
	cfg := sampleConfig(t)

	anonPoC := BuildSanitizedCurlPoC(oracle.Finding{
		Method:        "GET",
		RouteTemplate: "/api/public/{id}",
		SourceActor:   "tenant_a",
		ProbeActor:    "anonymous",
		Evidence: oracle.SanitizedEvidence{
			SanitizedMethod: "GET",
			SanitizedPath:   "/api/public/7",
		},
	}, "http://127.0.0.1:8080", cfg)
	if strings.Contains(anonPoC, "Authorization") || strings.Contains(anonPoC, "TENANTDIFF_PROBE_AUTH") {
		t.Fatalf("anonymous PoC must not include auth headers: %s", anonPoC)
	}

	spoofPoC := BuildSanitizedCurlPoC(oracle.Finding{
		Method:        "GET",
		RouteTemplate: "/api/orders/{id}",
		SourceActor:   "tenant_a",
		ProbeActor:    "tenant_b",
		Evidence: oracle.SanitizedEvidence{
			SanitizedMethod:  "GET",
			SanitizedHost:    "acme.internal",
			SanitizedPath:    "/api/orders/11",
			SanitizedQuery:   "api_key=[REDACTED]",
			ProbeContextMode: "spoofed_source_context",
		},
	}, "http://127.0.0.1:8080", cfg)
	for _, want := range []string{
		`-H "Authorization: Bearer $TENANT_B_TOKEN"`,
		`-H 'X-Tenant-ID: org-acme'`,
		`-H 'Host: acme.internal'`,
		`'http://127.0.0.1:8080/api/orders/11?api_key=[REDACTED]'`,
	} {
		if !strings.Contains(spoofPoC, want) {
			t.Fatalf("spoof PoC missing %q: %s", want, spoofPoC)
		}
	}

	nativeEscapedPoC := BuildSanitizedCurlPoC(oracle.Finding{
		Method:      "GET",
		SourceActor: "tenant_a",
		ProbeActor:  "tenant_b",
		Evidence: oracle.SanitizedEvidence{
			SanitizedPath:    "/api/notes/1",
			ProbeContextMode: "native_context",
		},
	}, "http://127.0.0.1:8080", cfg)
	if !strings.Contains(nativeEscapedPoC, `'X-Note: team'\''s sandbox'`) {
		t.Fatalf("expected POSIX single-quote escaping in PoC: %s", nativeEscapedPoC)
	}

	acqPoC := BuildSanitizedCurlPoC(oracle.Finding{
		Method:     "GET",
		ProbeActor: "service_c",
		Evidence:   oracle.SanitizedEvidence{SanitizedPath: "/api/items/2"},
	}, "http://127.0.0.1:8080", cfg)
	if !strings.Contains(acqPoC, `-H "Authorization: $TENANTDIFF_PROBE_AUTH"`) {
		t.Fatalf("acquire actor PoC must use symbolic placeholder: %s", acqPoC)
	}
}

func TestReport_ZeroSecretsAndCIMode(t *testing.T) {
	t.Setenv("CI", "true")
	t.Setenv("TENANT_A_TOKEN", "raw-super-secret-token-alpha-9876")
	t.Setenv("TENANT_B_TOKEN", "raw-super-secret-token-beta-5432")

	cfg := sampleConfig(t)
	res := sampleRunResult()

	var termBuf, jsonBuf bytes.Buffer
	opts := Options{Config: cfg, BaseURL: "http://127.0.0.1:8080"}
	if err := RenderTerminal(&termBuf, res, opts); err != nil {
		t.Fatal(err)
	}
	if err := RenderJSON(&jsonBuf, res, opts); err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(termBuf.String(), "redaction=ci-strict") {
		t.Fatalf("expected redaction=ci-strict in CI terminal output:\n%s", termBuf.String())
	}
	if !strings.Contains(jsonBuf.String(), `"redaction_mode": "ci-strict"`) {
		t.Fatalf("expected redaction_mode=ci-strict in CI JSON output:\n%s", jsonBuf.String())
	}

	forbidden := []string{
		"raw-super-secret-token-alpha-9876",
		"raw-super-secret-token-beta-5432",
		"CANARY_SECRET_NEVER_PRINT_9911",
	}
	for _, secret := range forbidden {
		if strings.Contains(termBuf.String(), secret) || strings.Contains(jsonBuf.String(), secret) {
			t.Fatalf("report leaked raw secret %q", secret)
		}
	}
}
