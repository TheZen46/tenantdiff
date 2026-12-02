// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package oracle

import (
	"testing"

	"github.com/TheZen46/tenantdiff/internal/align"
	"github.com/TheZen46/tenantdiff/internal/config"
	"github.com/TheZen46/tenantdiff/internal/trace"
)

func TestComputeCardinalityAndCollectionGuard(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		wantCnt int
		wantCol bool
	}{
		{"top_array_empty", `[]`, 0, true},
		{"top_array_two", `[{"id":1},{"id":2}]`, 2, true},
		{"envelope_items_empty", `{"items":[],"total":5}`, 0, true},
		{"envelope_data_three", `{"data":[1,2,3]}`, 3, true},
		{"sole_custom_array", `{"invoices":[{"id":10}]}`, 1, true},
		{"single_object", `{"id":42,"owner":"acme"}`, 1, false},
		{"empty_object", `{}`, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cnt, col := ComputeCardinality([]byte(tc.raw))
			if cnt != tc.wantCnt || col != tc.wantCol {
				t.Fatalf("got (%d, %v), want (%d, %v)", cnt, col, tc.wantCnt, tc.wantCol)
			}
		})
	}

	// BuildSharedSets must suspend V_shared_item when card(P_B_own) == 0.
	a1 := ProbeSnapshot{
		ItemCount:     1,
		HasCollection: true,
		Leaves: []trace.JSONLeaf{
			{Path: "$.meta.version", Type: trace.LeafString, Value: "v1"},
			{Path: "$.items[*].title", Type: trace.LeafString, Value: "SharedHeader"},
		},
	}
	bEmpty := ProbeSnapshot{
		ItemCount:     0,
		HasCollection: true,
		Leaves: []trace.JSONLeaf{
			{Path: "$.meta.version", Type: trace.LeafString, Value: "v1"},
		},
	}
	env, item, hasItem := BuildSharedSets(a1, bEmpty, nil)
	if hasItem || len(item) != 0 || len(env) != 1 {
		t.Fatalf("expected item baseline suspended when bOwn.ItemCount==0, got hasItem=%v env=%d item=%d", hasItem, len(env), len(item))
	}
}

func TestClassifyAtomicEntropy_AntiKC1ProseGuard(t *testing.T) {
	cases := []struct {
		name      string
		leaf      trace.JSONLeaf
		wantStr   bool
		wantUniq  bool
		wantProse bool
	}{
		{"uuid", trace.JSONLeaf{Type: trace.LeafString, Value: "550e8400-e29b-41d4-a716-446655440000"}, true, true, false},
		{"ulid", trace.JSONLeaf{Type: trace.LeafString, Value: "01ARZ3NDEKTSV4RRFFQ69G5FAV"}, true, true, false},
		{"email", trace.JSONLeaf{Type: trace.LeafString, Value: "billing@acme.local"}, true, true, false},
		{"opaque_key", trace.JSONLeaf{Type: trace.LeafString, Value: "X9kL2pQ7mR4zW8vN"}, true, true, false},
		{"timestamp_ignored", trace.JSONLeaf{Type: trace.LeafString, Value: "2026-12-01T15:00:00Z"}, false, false, false},
		{"prose_with_spaces", trace.JSONLeaf{Type: trace.LeafString, Value: "# Incident Report\nThis dashboard displays high-entropy prose 550e8400!"}, false, false, true},
		{"long_spaceless_gt128", trace.JSONLeaf{Type: trace.LeafString, Value: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdef"}, false, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, u, p := ClassifyAtomicEntropy(tc.leaf)
			if s != tc.wantStr || u != tc.wantUniq || p != tc.wantProse {
				t.Fatalf("got (strong=%v, uniq=%v, prose=%v), want (%v, %v, %v)", s, u, p, tc.wantStr, tc.wantUniq, tc.wantProse)
			}
		})
	}
}

func TestBuildVolatilityMaskAndInputTokens(t *testing.T) {
	a1 := []trace.JSONLeaf{
		{Path: "$.id", Type: trace.LeafNumber, Value: "42"},
		{Path: "$.request_id", Type: trace.LeafString, Value: "req-111-aaa"},
		{Path: "$.owner", Type: trace.LeafString, Value: "acme"},
	}
	a2 := []trace.JSONLeaf{
		{Path: "$.id", Type: trace.LeafNumber, Value: "42"},
		{Path: "$.request_id", Type: trace.LeafString, Value: "req-222-bbb"},
		{Path: "$.owner", Type: trace.LeafString, Value: "acme"},
	}
	vol := BuildVolatilityMask(a1, a2)
	if _, ok := vol["$.request_id"]; !ok || len(vol) != 1 {
		t.Fatalf("expected only $.request_id in volatility mask, got %+v", vol)
	}

	tokens := ExtractInputTokens(align.ProbeVector{
		EscapedPath: "/api/v1/items/550e8400-e29b-41d4-a716-446655440000",
		RawQuery:    "org=acme%20corp",
		Headers:     map[string]string{"X-Tenant": "org-b"},
	}, nil)
	if _, ok := tokens["550e8400-e29b-41d4-a716-446655440000"]; !ok {
		t.Fatalf("expected path UUID in InputTokens")
	}
	if _, ok := tokens["acme corp"]; !ok {
		t.Fatalf("expected unescaped query token in InputTokens")
	}
}

func TestFinalizeRun_ThreeBranchCanaryAuditAndPrecedence(t *testing.T) {
	cfgWithCanary, err := config.ParseConfig([]byte(`
schema_version: 1
target: { base_url: http://127.0.0.1:8080 }
actors:
  a: { tenant: acme, verify_url: /me, auth: { env: { Authorization: { var: A } } } }
  b: { tenant: globex, verify_url: /me, auth: { env: { Authorization: { var: B } } } }
canaries:
  a:
    - name: acme_secret
      value: "canary-acme-99"
`))
	if err != nil {
		t.Fatal(err)
	}
	cfgNoCanary, err := config.ParseConfig([]byte(`
schema_version: 1
target: { base_url: http://127.0.0.1:8080 }
actors:
  a: { tenant: acme, verify_url: /me, auth: { env: { Authorization: { var: A } } } }
  b: { tenant: globex, verify_url: /me, auth: { env: { Authorization: { var: B } } } }
`))
	if err != nil {
		t.Fatal(err)
	}

	// Branch 1: Declared canary with 0 hits -> exit 2.
	r1 := FinalizeRun(FinalizeInput{
		Config:          cfgWithCanary,
		HasTraceB:       true,
		Findings:        []Finding{{Status: StatusPass}},
		MatchedCanaries: map[string]struct{}{},
	})
	if r1.ExitCode != 2 || r1.CanaryAudit.FailureCode != "CANARY_AUDIT_FAILED" {
		t.Fatalf("expected exit 2 CANARY_AUDIT_FAILED, got %+v", r1)
	}

	// Branch 2: Zero canaries + no Trace_B -> exit 2 INSUFFICIENT_ORACLE_INPUT.
	r2 := FinalizeRun(FinalizeInput{
		Config:    cfgNoCanary,
		HasTraceB: false,
		Findings:  []Finding{{Status: StatusPass}},
	})
	if r2.ExitCode != 2 || r2.CanaryAudit.FailureCode != config.ErrCodeInsufficientOracleInput {
		t.Fatalf("expected exit 2 INSUFFICIENT_ORACLE_INPUT, got %+v", r2)
	}

	// Branch 3: Pure Twin-Trace (zero canaries + Trace_B) -> exit 0.
	r3 := FinalizeRun(FinalizeInput{
		Config:    cfgNoCanary,
		HasTraceB: true,
		Findings:  []Finding{{Status: StatusPass}},
	})
	if r3.ExitCode != 0 || !r3.CanaryAudit.Passed {
		t.Fatalf("expected exit 0 in pure Twin-Trace mode, got %+v", r3)
	}

	// Strict precedence: CONFIRMED >= 1 yields exit 1 (Degraded=true) even when unverified_ratio > 20% and Canary Audit failed.
	rPrec := FinalizeRun(FinalizeInput{
		Config:    cfgWithCanary,
		HasTraceB: true,
		Findings: []Finding{
			{Status: StatusConfirmed, RuleID: RuleBOLARead},
			{Status: StatusInconclusive},
		},
		MatchedCanaries: map[string]struct{}{},
	})
	if rPrec.ExitCode != 1 || !rPrec.Degraded || len(rPrec.IntegrityErrors) == 0 {
		t.Fatalf("expected exit 1 with Degraded=true overriding exit 2 errors, got %+v", rPrec)
	}
}

func mustOracleConfig(t *testing.T, body string) *config.Config {
	t.Helper()
	cfg, err := config.ParseConfig([]byte(body))
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}
	return cfg
}

func TestEvaluateProbe_SkippedEmptyVsInconclusiveTeardown(t *testing.T) {
	cfg := mustOracleConfig(t, `
schema_version: 1
target: { base_url: http://127.0.0.1:8080 }
actors:
  tenant_a: { tenant: acme, verify_url: /me, auth: { env: { Authorization: { var: A } } } }
  tenant_b: { tenant: globex, verify_url: /me, auth: { env: { Authorization: { var: B } } } }
canaries:
  tenant_a: ["canary-alpha"]
`)
	grp := align.AlignedGroup{Method: "GET", RouteTemplate: "/api/v1/orgs/{org}/hooks", Lane: align.LaneTwinMatched}
	vec := align.ProbeVector{Method: "GET", EscapedPath: "/api/v1/orgs/org_alpha/hooks", ProbeActor: "tenant_b"}

	for _, body := range []string{`[]`, `{}`, `{"data":[]}`} {
		f := EvaluateProbe(ProbeEvalInput{
			Group:       grp,
			SourceActor: "tenant_a",
			ProbeActor:  "tenant_b",
			Vector:      vec,
			A1: ProbeSnapshot{
				StatusCode:  200,
				ContentType: "application/json",
				RawBody:     []byte(body),
			},
			Config: cfg,
		})
		if f.Status != StatusSkippedEmpty || f.Evidence.Reason != "a1-empty-json" {
			t.Fatalf("body %s: expected SKIPPED_EMPTY (a1-empty-json), got %s (%s)", body, f.Status, f.Evidence.Reason)
		}
	}

	badSnapshots := []ProbeSnapshot{
		{StatusCode: 404, ContentType: "application/json", RawBody: []byte(`{}`)},
		{StatusCode: 410, ContentType: "application/json", RawBody: []byte(`[]`)},
		{StatusCode: 500, ContentType: "application/json", RawBody: []byte(`{}`)},
		{StatusCode: 200, ContentType: "application/json", RawBody: []byte("")},
		{StatusCode: 200, ContentType: "text/html", RawBody: []byte(`<html><form><input type="password"/></form></html>`)},
		{TransportError: "dial tcp refused"},
	}
	for i, snap := range badSnapshots {
		f := EvaluateProbe(ProbeEvalInput{
			Group:       grp,
			SourceActor: "tenant_a",
			ProbeActor:  "tenant_b",
			Vector:      vec,
			A1:          snap,
			Config:      cfg,
		})
		if f.Status != StatusInconclusive || f.Evidence.Reason != "a1-dead-or-empty" {
			t.Fatalf("bad case #%d: expected INCONCLUSIVE (a1-dead-or-empty), got %s (%s)", i, f.Status, f.Evidence.Reason)
		}
	}
}

func TestFinalizeRun_SkippedEmptyBalanceAndZeroEvalGuard(t *testing.T) {
	cfg := mustOracleConfig(t, `
schema_version: 1
target: { base_url: http://127.0.0.1:8080 }
actors:
  tenant_a: { tenant: acme, verify_url: /me, auth: { env: { Authorization: { var: A } } } }
  tenant_b: { tenant: globex, verify_url: /me, auth: { env: { Authorization: { var: B } } } }
canaries:
  tenant_a: ["canary-alpha"]
`)
	matched := map[string]struct{}{CanaryLogicalName("tenant_a", 0, cfg.Canaries["tenant_a"][0]): {}}

	// 2 PASS + 1 SKIPPED_EMPTY -> unverified_ratio=0%, exit 0, TotalUniqueRoutes=3.
	rPass := FinalizeRun(FinalizeInput{
		Config:          cfg,
		HasTraceB:       true,
		MatchedCanaries: matched,
		Findings: []Finding{
			{Status: StatusPass},
			{Status: StatusPass},
			{Status: StatusSkippedEmpty},
		},
	})
	if rPass.ExitCode != 0 || rPass.Balance.SkippedEmpty != 1 || rPass.Balance.UnverifiedRatio != 0 || rPass.Balance.TotalUniqueRoutes != 3 {
		t.Fatalf("expected exit 0 with SkippedEmpty=1 and UnverifiedRatio=0, got %+v", rPass)
	}

	// Contrast with 2 PASS + 1 INCONCLUSIVE -> unverified_ratio=33.33% -> exit 2.
	rInc := FinalizeRun(FinalizeInput{
		Config:          cfg,
		HasTraceB:       true,
		MatchedCanaries: matched,
		Findings: []Finding{
			{Status: StatusPass},
			{Status: StatusPass},
			{Status: StatusInconclusive},
		},
	})
	if rInc.ExitCode != 2 || rInc.Balance.Inconclusive != 1 || rInc.Balance.UnverifiedRatio <= 0.30 {
		t.Fatalf("expected exit 2 UNVERIFIED_RATIO_EXCEEDED for INCONCLUSIVE, got %+v", rInc)
	}

	// If ALL routes are SKIPPED_EMPTY (E_eval == 0), still exit 2 ZERO_EVALUATED_ENDPOINTS.
	rZero := FinalizeRun(FinalizeInput{
		Config:          cfg,
		HasTraceB:       true,
		MatchedCanaries: matched,
		Findings: []Finding{
			{Status: StatusSkippedEmpty},
			{Status: StatusSkippedEmpty},
		},
	})
	if rZero.ExitCode != 2 || len(rZero.IntegrityErrors) == 0 || rZero.IntegrityErrors[0].Code != "ZERO_EVALUATED_ENDPOINTS" {
		t.Fatalf("expected exit 2 ZERO_EVALUATED_ENDPOINTS when E_eval==0, got %+v", rZero)
	}
}

func TestEvaluateMutation_RuleIDMapping(t *testing.T) {
	cfg := mustOracleConfig(t, `
schema_version: 1
target: { base_url: http://127.0.0.1:8080, ephemeral: true }
actors:
  tenant_a: { tenant: acme, role: admin, verify_url: /me, auth: { env: { Authorization: { var: A } } } }
  tenant_b: { tenant: globex, role: member, verify_url: /me, auth: { env: { Authorization: { var: B } } } }
  low_a:    { tenant: acme, role: viewer, verify_url: /me, auth: { env: { Authorization: { var: L } } } }
`)
	sBefore := ProbeSnapshot{
		StatusCode:  200,
		ContentType: "application/json",
		Leaves:      []trace.JSONLeaf{{Path: "$.note", Type: trace.LeafString, Value: "old"}},
	}
	sAfter := ProbeSnapshot{
		StatusCode:  200,
		ContentType: "application/json",
		Leaves:      []trace.JSONLeaf{{Path: "$.note", Type: trace.LeafString, Value: "new"}},
	}
	okProbe := ProbeSnapshot{StatusCode: 200, ContentType: "application/json"}

	cases := []struct {
		name       string
		probeActor string
		adminOnly  bool
		wantRule   RuleID
	}{
		{"cross_tenant_write", "tenant_b", false, RuleBOLAMutation},
		{"same_tenant_low_role_write", "low_a", false, RuleBFLAAction},
		{"declared_admin_only_write", "tenant_b", true, RuleBFLAAction},
		{"unauthenticated_write", "anonymous", false, RuleBOLAUnauth},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := EvaluateMutation(MutationEvalInput{
				Group: align.AlignedGroup{
					Method:        "PATCH",
					RouteTemplate: "/api/items/{id}",
					Lane:          align.LaneTwinMatched,
					IsAdminOnly:   tc.adminOnly,
				},
				SourceActor: "tenant_a",
				ProbeActor:  tc.probeActor,
				Vector:      align.ProbeVector{Method: "PATCH", EscapedPath: "/api/items/1", ProbeActor: tc.probeActor},
				SBefore:     sBefore,
				Probe:       okProbe,
				SAfter:      &sAfter,
				TargetField: "$.note",
				BeforeValue: "old",
				TargetValue: "new",
				Config:      cfg,
			})
			if f.Status != StatusConfirmed || f.RuleID != tc.wantRule || f.Evidence.ConfirmBasis != BasisCausalWriteC4 {
				t.Fatalf("expected CONFIRMED %s (C4), got %+v", tc.wantRule, f)
			}
		})
	}
}
