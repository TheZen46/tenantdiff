// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/TheZen46/tenantdiff/internal/oracle"
)

func TestRenderSARIF_SchemaAndUniquePartialFingerprints(t *testing.T) {
	t.Setenv("CI", "false")
	t.Setenv("TENANT_A_TOKEN", "raw-token-alpha-secret")
	t.Setenv("TENANT_B_TOKEN", "raw-token-beta-secret")

	cfg := sampleConfig(t)
	res := sampleRunResult()
	res.Findings = append(res.Findings,
		oracle.Finding{
			Status:        oracle.StatusConfirmed,
			RuleID:        oracle.RuleBOLAMutation,
			Fingerprint:   "tdv1:44444444444444444444444444444444",
			Method:        "PATCH",
			RouteTemplate: "/api/docs/{id}",
			SourceActor:   "tenant_a",
			ProbeActor:    "tenant_b",
			Evidence: oracle.SanitizedEvidence{
				RuleID:           oracle.RuleBOLAMutation,
				ConfirmBasis:     oracle.BasisCausalWriteC4,
				Reason:           "causal-write-confirmed",
				LeakedFields:     []string{"title"},
				ProbeStatusCode:  200,
				A1StatusCode:     200,
				SanitizedMethod:  "PATCH",
				SanitizedPath:    "/api/docs/10",
				ProbeContextMode: "native_context",
				VectorKind:       "pure_foreign",
			},
		},
		oracle.Finding{
			Status:        oracle.StatusPass,
			Method:        "GET",
			RouteTemplate: "/api/health",
			SourceActor:   "tenant_a",
			ProbeActor:    "tenant_b",
		},
	)

	var buf1, buf2 bytes.Buffer
	if err := RenderSARIF(&buf1, res, Options{
		ToolVersion: "0.1.0-test",
		BaseURL:     "http://127.0.0.1:8080",
		ConfigPath:  "configs/tenantdiff.yaml",
		Config:      cfg,
	}); err != nil {
		t.Fatalf("RenderSARIF #1 failed: %v", err)
	}
	if err := RenderSARIF(&buf2, res, Options{
		ToolVersion: "0.1.0-test",
		BaseURL:     "http://127.0.0.1:8080",
		ConfigPath:  "other/path/tenantdiff.yaml",
		Config:      cfg,
	}); err != nil {
		t.Fatalf("RenderSARIF #2 failed: %v", err)
	}

	var doc1, doc2 sarifLog
	if err := json.Unmarshal(buf1.Bytes(), &doc1); err != nil {
		t.Fatalf("unmarshal sarif: %v", err)
	}
	if err := json.Unmarshal(buf2.Bytes(), &doc2); err != nil {
		t.Fatalf("unmarshal sarif #2: %v", err)
	}

	if doc1.Version != SARIFVersion || doc1.Schema != SARIFSchemaURI || len(doc1.Runs) != 1 {
		t.Fatalf("unexpected SARIF envelope: %+v", doc1)
	}
	run := doc1.Runs[0]
	if len(run.Tool.Driver.Rules) != 6 {
		t.Fatalf("expected 6 SARIF rules (TD001..TD006), got %d", len(run.Tool.Driver.Rules))
	}
	// Only 2 CONFIRMED + 1 SUSPECTED should be emitted (PASS & BASELINED excluded).
	if len(run.Results) != 3 {
		t.Fatalf("expected 3 SARIF results, got %d: %+v", len(run.Results), run.Results)
	}

	seenFP := make(map[string]struct{})
	foundMutationPoC := false
	for i, r := range run.Results {
		if r.Level != "error" && r.Level != "warning" {
			t.Fatalf("unexpected level %q", r.Level)
		}
		if len(r.Locations) != 1 || r.Locations[0].PhysicalLocation.ArtifactLocation.URI != "configs/tenantdiff.yaml" || r.Locations[0].PhysicalLocation.Region.StartLine != 1 {
			t.Fatalf("unexpected physicalLocation: %+v", r.Locations)
		}
		fp := r.PartialFingerprints["tenantdiff/v1"]
		if fp == "" || strings.HasPrefix(fp, "tdv1:") {
			t.Fatalf("invalid SARIF partialFingerprint %q", fp)
		}
		if _, dup := seenFP[fp]; dup {
			t.Fatalf("duplicate SARIF partialFingerprint %q", fp)
		}
		seenFP[fp] = struct{}{}

		// Verify partialFingerprint does not depend on ConfigPath.
		if fp != doc2.Runs[0].Results[i].PartialFingerprints["tenantdiff/v1"] {
			t.Fatalf("partialFingerprint changed when ConfigPath changed: %q vs %q",
				fp, doc2.Runs[0].Results[i].PartialFingerprints["tenantdiff/v1"])
		}
		if poc, ok := r.Properties["sanitized_poc"].(string); ok && strings.Contains(poc, "[MUTATION - DO NOT RUN ON PROD]") {
			foundMutationPoC = true
		}
	}
	if !foundMutationPoC {
		t.Fatalf("expected [MUTATION - DO NOT RUN ON PROD] in mutation SARIF PoC")
	}
	if len(run.Invocations) != 1 || len(run.Invocations[0].ToolExecutionNotifications) == 0 {
		t.Fatalf("expected integrity notification in SARIF invocation, got %+v", run.Invocations)
	}

	raw := buf1.String()
	for _, secret := range []string{"raw-token-alpha-secret", "raw-token-beta-secret", "CANARY_SECRET_NEVER_PRINT_9911"} {
		if strings.Contains(raw, secret) {
			t.Fatalf("SARIF leaked raw secret %q:\n%s", secret, raw)
		}
	}

	// Verify SARIFMinSeverity: "confirmed" drops SUSPECTED warnings and supports TD006 cleanly.
	res.Findings = append(res.Findings, oracle.Finding{
		Status:        oracle.StatusConfirmed,
		RuleID:        oracle.RuleBOLAFKInjection,
		Fingerprint:   "tdv1:55555555555555555555555555555555",
		Method:        "PATCH",
		RouteTemplate: "/presets/{id}",
		SourceActor:   "tenant_a",
		ProbeActor:    "tenant_b",
		Evidence: oracle.SanitizedEvidence{
			RuleID:           oracle.RuleBOLAFKInjection,
			ConfirmBasis:     oracle.BasisCausalFKInjectionC4,
			Reason:           "causal-fk-ownership-transfer-to-sa",
			LeakedFields:     []string{"$.data.user"},
			ProbeStatusCode:  200,
			A1StatusCode:     200,
			SanitizedMethod:  "PATCH",
			SanitizedPath:    "/presets/2",
			ProbeContextMode: "native_context",
			VectorKind:       "pure_foreign",
		},
	})
	var bufConfirmed bytes.Buffer
	if err := RenderSARIF(&bufConfirmed, res, Options{
		ToolVersion:      "0.2.0-test",
		BaseURL:          "http://127.0.0.1:8080",
		ConfigPath:       "tenantdiff.yaml",
		SARIFMinSeverity: "confirmed",
		Config:           cfg,
	}); err != nil {
		t.Fatalf("RenderSARIF confirmed-only failed: %v", err)
	}
	var docConf sarifLog
	if err := json.Unmarshal(bufConfirmed.Bytes(), &docConf); err != nil {
		t.Fatalf("unmarshal confirmed-only SARIF: %v", err)
	}
	if len(docConf.Runs[0].Results) != 3 {
		t.Fatalf("expected 3 CONFIRMED-only SARIF results (SUSPECTED omitted), got %d", len(docConf.Runs[0].Results))
	}
	for _, r := range docConf.Runs[0].Results {
		if r.Level != "error" {
			t.Fatalf("expected only error level under SARIFMinSeverity=confirmed, got %q", r.Level)
		}
	}
	if !strings.Contains(bufConfirmed.String(), `<source_actor_fk_id>`) {
		t.Fatalf("expected TD006 PoC placeholder in SARIF, got:\n%s", bufConfirmed.String())
	}
}
