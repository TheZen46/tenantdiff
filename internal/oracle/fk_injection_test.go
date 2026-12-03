// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package oracle

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/TheZen46/tenantdiff/internal/align"
	"github.com/TheZen46/tenantdiff/internal/config"
	"github.com/TheZen46/tenantdiff/internal/trace"
)

func fkTestConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg, err := config.ParseConfig([]byte(`
schema_version: 1
target:
  base_url: http://127.0.0.1:8055
  ephemeral: true
actors:
  tenant_a:
    tenant: acme
    verify_url: /users/me
    auth: { env: { Authorization: { var: TOK_A, prefix: "Bearer " } } }
  tenant_b:
    tenant: globex
    verify_url: /users/me
    auth: { env: { Authorization: { var: TOK_B, prefix: "Bearer " } } }
canaries:
  tenant_a: ["canary-preset-secret-a"]
mutations:
  fk_fields: ["workspace_id"]
`))
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}
	return cfg
}

func TestBuildAndEvaluateFKInjection_DirectusOwnershipTransferAndGuards(t *testing.T) {
	cfg := fkTestConfig(t)
	uuidA := "11111111-1111-4111-8111-111111111111"
	uuidB := "22222222-2222-4222-8222-222222222222"

	sBeforeBBody := []byte(`{"data":{"id":2,"bookmark":"globex-view","user":"` + uuidB + `"}}`)
	leavesB, _ := trace.FlattenJSON(sBeforeBBody)
	sBeforeB := ProbeSnapshot{StatusCode: 200, ContentType: "application/json", RawBody: sBeforeBBody, Leaves: leavesB}

	sBeforeABody := []byte(`{"data":{"id":1,"bookmark":"canary-preset-secret-a","user":"` + uuidA + `"}}`)
	leavesA, _ := trace.FlattenJSON(sBeforeABody)
	sBeforeA := ProbeSnapshot{StatusCode: 200, ContentType: "application/json", RawBody: sBeforeABody, Leaves: leavesA}

	payload, ok := BuildFKInjectionPayload(FKInjectionBuildInput{
		Method:          "PATCH",
		SourceActor:     "tenant_a",
		ProbeActor:      "tenant_b",
		SBeforeA:        &sBeforeA,
		SBeforeB:        sBeforeB,
		MatchedBReqBody: json.RawMessage(`{"bookmark":"globex-view"}`),
		IdentityIDs:     map[string]string{"tenant_a": uuidA, "tenant_b": uuidB},
		Config:          cfg,
	})
	if !ok {
		t.Fatalf("expected BuildFKInjectionPayload to succeed")
	}
	if payload.ReadPath != "$.data.user" || payload.InjectedValue != uuidA || !strings.Contains(string(payload.Body), uuidA) {
		t.Fatalf("unexpected FK payload: %+v body=%s", payload, string(payload.Body))
	}

	g := align.AlignedGroup{
		Method:        "PATCH",
		RouteTemplate: "/presets/{id}",
		Lane:          align.LaneTwinMatched,
	}
	vec := align.ProbeVector{
		Kind:        align.VectorPureForeign,
		ContextMode: align.ContextNative,
		ProbeActor:  "tenant_b",
		Method:      "PATCH",
		EscapedPath: "/presets/2",
	}

	// Proof 2 (Directus CVE-2024-6534): B loses access (403) after ownership transfer while A gains access to R_B.
	sBeforeAOnRB := &ProbeSnapshot{StatusCode: 403, ContentType: "application/json"}
	afterABody := []byte(`{"data":{"id":2,"bookmark":"globex-view","user":"` + uuidA + `"}}`)
	afterALeaves, _ := trace.FlattenJSON(afterABody)
	resTransfer := EvaluateFKInjection(FKInjectionEvalInput{
		Group:         g,
		SourceActor:   "tenant_a",
		ProbeActor:    "tenant_b",
		Vector:        vec,
		SBeforeB:      sBeforeB,
		SBeforeAOnRB:  sBeforeAOnRB,
		Probe:         ProbeSnapshot{StatusCode: 200, ContentType: "application/json", RawBody: afterABody, Leaves: afterALeaves},
		SAfterB:       &ProbeSnapshot{StatusCode: 403, ContentType: "application/json"},
		SAfterAOnRB:   &ProbeSnapshot{StatusCode: 200, ContentType: "application/json", RawBody: afterABody, Leaves: afterALeaves},
		FKField:       payload.ReadPath,
		BeforeValue:   payload.BeforeValue,
		InjectedValue: payload.InjectedValue,
		Config:        cfg,
	})
	if resTransfer.Status != StatusConfirmed || resTransfer.RuleID != RuleBOLAFKInjection || resTransfer.Evidence.ConfirmBasis != BasisCausalFKInjectionC4 {
		t.Fatalf("expected CONFIRMED TD006 on ownership transfer, got %+v", resTransfer)
	}

	// Patched 403 + benign ControlProbeRB 200 -> PASS (not INCONCLUSIVE).
	resBlocked := EvaluateFKInjection(FKInjectionEvalInput{
		Group:                 g,
		SourceActor:           "tenant_a",
		ProbeActor:            "tenant_b",
		Vector:                vec,
		SBeforeB:              sBeforeB,
		SBeforeAOnRB:          sBeforeAOnRB,
		Probe:                 ProbeSnapshot{StatusCode: 403, ContentType: "application/json"},
		ControlProbeRB:        &ProbeSnapshot{StatusCode: 200},
		ControlProbeAttempted: true,
		FKField:               payload.ReadPath,
		BeforeValue:           payload.BeforeValue,
		InjectedValue:         payload.InjectedValue,
		Config:                cfg,
	})
	if resBlocked.Status != StatusPass || resBlocked.Evidence.Reason != "fk-injection-blocked" {
		t.Fatalf("expected PASS fk-injection-blocked, got %+v", resBlocked)
	}

	// Patched 403 with broken control probe -> INCONCLUSIVE.
	resBrokenCtrl := EvaluateFKInjection(FKInjectionEvalInput{
		Group:                 g,
		SourceActor:           "tenant_a",
		ProbeActor:            "tenant_b",
		Vector:                vec,
		SBeforeB:              sBeforeB,
		Probe:                 ProbeSnapshot{StatusCode: 403},
		ControlProbeRB:        &ProbeSnapshot{StatusCode: 422},
		ControlProbeAttempted: true,
		FKField:               payload.ReadPath,
		BeforeValue:           payload.BeforeValue,
		InjectedValue:         payload.InjectedValue,
		Config:                cfg,
	})
	if resBrokenCtrl.Status != StatusInconclusive {
		t.Fatalf("expected INCONCLUSIVE when control probe fails, got %+v", resBrokenCtrl)
	}

	// Silent-ignore 200 where S_after_B still has uuidB -> PASS.
	resSilent := EvaluateFKInjection(FKInjectionEvalInput{
		Group:         g,
		SourceActor:   "tenant_a",
		ProbeActor:    "tenant_b",
		Vector:        vec,
		SBeforeB:      sBeforeB,
		SBeforeAOnRB:  sBeforeAOnRB,
		Probe:         ProbeSnapshot{StatusCode: 200, ContentType: "application/json", RawBody: sBeforeBBody, Leaves: leavesB},
		SAfterB:       &sBeforeB,
		SAfterAOnRB:   sBeforeAOnRB,
		FKField:       payload.ReadPath,
		BeforeValue:   payload.BeforeValue,
		InjectedValue: payload.InjectedValue,
		Config:        cfg,
	})
	if resSilent.Status != StatusPass || resSilent.Evidence.Reason != "silent-ignore-fk" {
		t.Fatalf("expected PASS silent-ignore-fk, got %+v", resSilent)
	}
}

func TestBuildFKInjectionPayload_PreservesNumericCustomFKAndCanaryProof(t *testing.T) {
	cfg := fkTestConfig(t)
	sBeforeBBody := []byte(`{"id":9,"workspace_id":200,"note":"globex"}`)
	leavesB, _ := trace.FlattenJSON(sBeforeBBody)
	sBeforeB := ProbeSnapshot{StatusCode: 200, ContentType: "application/json", RawBody: sBeforeBBody, Leaves: leavesB}

	payload, ok := BuildFKInjectionPayload(FKInjectionBuildInput{
		Method:      "PATCH",
		SourceActor: "tenant_a",
		ProbeActor:  "tenant_b",
		SBeforeB:    sBeforeB,
		IdentityIDs: map[string]string{"tenant_a": "100", "tenant_b": "200"},
		Config:      cfg,
	})
	if !ok {
		t.Fatalf("expected custom numeric workspace_id FK payload")
	}
	if !strings.Contains(string(payload.Body), `"workspace_id":100`) {
		t.Fatalf("expected numeric workspace_id:100 preserved in JSON, got %s", string(payload.Body))
	}

	// Canary Proof 3: S_after_B leaks source canary absent before mutation.
	afterBody := []byte(`{"id":9,"workspace_id":200,"note":"canary-preset-secret-a"}`)
	afterLeaves, _ := trace.FlattenJSON(afterBody)
	resCanary := EvaluateFKInjection(FKInjectionEvalInput{
		Group:         align.AlignedGroup{Method: "PATCH", RouteTemplate: "/items/{id}", Lane: align.LaneTwinMatched},
		SourceActor:   "tenant_a",
		ProbeActor:    "tenant_b",
		Vector:        align.ProbeVector{ProbeActor: "tenant_b", ContextMode: align.ContextNative, Method: "PATCH", EscapedPath: "/items/9"},
		SBeforeB:      sBeforeB,
		Probe:         ProbeSnapshot{StatusCode: 200, ContentType: "application/json", RawBody: afterBody, Leaves: afterLeaves},
		SAfterB:       &ProbeSnapshot{StatusCode: 200, ContentType: "application/json", RawBody: afterBody, Leaves: afterLeaves},
		FKField:       payload.ReadPath,
		BeforeValue:   payload.BeforeValue,
		InjectedValue: payload.InjectedValue,
		Config:        cfg,
	})
	if resCanary.Status != StatusConfirmed || resCanary.RuleID != RuleBOLAFKInjection || len(resCanary.Evidence.CanaryNames) == 0 {
		t.Fatalf("expected CONFIRMED TD006 via canary proof, got %+v", resCanary)
	}
}
