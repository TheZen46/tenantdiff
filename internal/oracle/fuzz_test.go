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

const fuzzSecretCanary = "CANARY_SECRET_RAW_NEVER_LEAK"

func FuzzEvaluateProbe(f *testing.F) {
	f.Add(200, []byte(`{"id":1,"note":"safe"}`), 200, []byte(`{"id":1,"note":"safe"}`), "tenant_b")
	f.Add(200, []byte(`{"id":1,"note":"`+fuzzSecretCanary+`"}`), 200, []byte(`{"id":1,"note":"`+fuzzSecretCanary+`"}`), "tenant_b")
	f.Add(200, []byte(`{"ok":true,"data":[{"id":"a1"}]}`), 403, []byte(`{"error":"forbidden"}`), "anonymous")
	f.Add(200, []byte(`[]`), 200, []byte(`[]`), "tenant_b")

	cfg, err := config.ParseConfig([]byte(`
schema_version: 1
target: { base_url: http://127.0.0.1:8080 }
actors:
  tenant_a: { tenant: acme, auth: { env: { Authorization: { var: A } } } }
  tenant_b: { tenant: globex, auth: { env: { Authorization: { var: B } } } }
canaries:
  tenant_a:
    - name: acme_fuzz_canary
      value: "` + fuzzSecretCanary + `"
`))
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(t *testing.T, a1Status int, a1Body []byte, probeStatus int, probeBody []byte, probeActor string) {
		if len(a1Body) > 16*1024 || len(probeBody) > 16*1024 || len(probeActor) > 32 {
			return
		}
		if probeActor != "anonymous" && probeActor != "tenant_b" {
			probeActor = "tenant_b"
		}
		a1Leaves, _ := trace.FlattenJSON(a1Body)
		a1Card, a1Coll := ComputeCardinality(a1Body)
		pLeaves, _ := trace.FlattenJSON(probeBody)
		pCard, pColl := ComputeCardinality(probeBody)

		in := ProbeEvalInput{
			Group: align.AlignedGroup{
				Method:        "GET",
				RouteTemplate: "/api/items/{id}",
				Lane:          align.LaneTwinMatched,
			},
			SourceActor: "tenant_a",
			ProbeActor:  probeActor,
			Vector: align.ProbeVector{
				Kind:        align.VectorPureForeign,
				ContextMode: align.ContextNative,
				ProbeActor:  probeActor,
				Method:      "GET",
				EscapedPath: "/api/items/1",
			},
			A1: ProbeSnapshot{
				StatusCode:    a1Status,
				ContentType:   "application/json",
				RawBody:       a1Body,
				Leaves:        a1Leaves,
				ItemCount:     a1Card,
				HasCollection: a1Coll,
			},
			Probe: ProbeSnapshot{
				StatusCode:    probeStatus,
				ContentType:   "application/json",
				RawBody:       probeBody,
				Leaves:        pLeaves,
				ItemCount:     pCard,
				HasCollection: pColl,
			},
			Config: cfg,
		}
		finding := EvaluateProbe(in)
		if finding.NeedsEscalation {
			bOwnBody := []byte(`{"id":2,"note":"globex-own"}`)
			bLeaves, _ := trace.FlattenJSON(bOwnBody)
			in.A2 = &in.A1
			in.BOwn = &ProbeSnapshot{StatusCode: 200, ContentType: "application/json", RawBody: bOwnBody, Leaves: bLeaves, ItemCount: 1}
			in.Neg = &ProbeSnapshot{StatusCode: 404, ContentType: "application/json"}
			finding = EvaluateProbe(in)
		}
		switch finding.Status {
		case StatusConfirmed, StatusSuspected, StatusPass, StatusBaselined,
			StatusInconclusive, StatusSkippedBudget, StatusSkippedEmpty, StatusSkippedUnpaired, StatusSkippedPolicy:
		default:
			t.Fatalf("unexpected verdict status %q", finding.Status)
		}
		encoded, err := json.Marshal(finding)
		if err != nil {
			t.Fatalf("marshal Finding failed: %v", err)
		}
		if strings.Contains(string(encoded), fuzzSecretCanary) {
			t.Fatalf("Finding JSON leaked raw canary value: %s", string(encoded))
		}
	})
}
