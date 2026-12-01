// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package trace

import (
	"strings"
	"testing"

	"github.com/TheZen46/tenantdiff/internal/config"
)

func testConfigForTrace(t *testing.T) *config.Config {
	t.Helper()
	cfg, err := config.ParseConfig([]byte(`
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
canaries:
  tenant_a: ["canary-acme-99"]
`))
	if err != nil {
		t.Fatalf("unexpected config error: %v", err)
	}
	return cfg
}

func TestParseReader_MinimalGetAndWriteAndFilters(t *testing.T) {
	cfg := testConfigForTrace(t)
	bigPad := strings.Repeat("x", MaxBodyBytes+10)

	ndjson := strings.Join([]string{
		// 1. Minimal 5-field GET
		`{"actor":"tenant_a","method":"get","url":"/api/v1/invoices/42","status":200,"res_body":{"id":42,"total":"10.00"}}`,
		// 2. 204 No Content DELETE
		`{"actor":"tenant_a","method":"DELETE","url":"/api/v1/invoices/42","status":204}`,
		// 3. Forward-compatible unknown field
		`{"actor":"tenant_a","method":"PATCH","url":"/api/v1/invoices/42","status":200,"req_body":{"note":"ok"},"res_body":{"id":42,"note":"ok"},"future_meta":"v2"}`,
		// 4. Non-JSON CSV payload -> non-json-payload
		`{"actor":"tenant_a","method":"GET","url":"/api/v1/export","status":200,"res_headers":{"Content-Type":"text/csv"},"res_body":"a,b\n1,2"}`,
		// 5. Auth/static noise
		`{"actor":"tenant_a","method":"GET","url":"/static/app.js","status":200,"res_body":{}}`,
		`{"actor":"tenant_a","method":"OPTIONS","url":"/api/v1/invoices","status":204}`,
		// 6. Non-2xx
		`{"actor":"tenant_a","method":"GET","url":"/api/v1/missing","status":404,"res_body":{"error":"not found"}}`,
		// 7. Body > 256 KiB -> body-truncated
		`{"actor":"tenant_a","method":"GET","url":"/api/v1/huge","status":200,"res_body":{"blob":"` + bigPad + `"}}`,
	}, "\n")

	res, err := ParseReader(strings.NewReader(ndjson), ParseOptions{Config: cfg, StrictSecrets: true})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(res.Records) != 3 {
		t.Fatalf("expected 3 eligible records, got %d (%+v)", len(res.Records), res.Records)
	}
	if res.Records[0].Method != "GET" || res.Records[0].URL.Host != "127.0.0.1:8080" {
		t.Fatalf("unexpected normalized first record: %+v", res.Records[0])
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "future_meta") {
		t.Fatalf("expected 1 aggregated unknown-field warning, got %+v", res.Warnings)
	}

	reasonCounts := make(map[string]int)
	for _, s := range res.Skipped {
		reasonCounts[s.Reason]++
	}
	if reasonCounts[SkipReasonNonJSONPayload] != 1 ||
		reasonCounts[SkipReasonAuthOrStaticNoise] != 2 ||
		reasonCounts[SkipReasonNon2xx] != 1 ||
		reasonCounts[SkipReasonBodyTruncated] != 1 {
		t.Fatalf("unexpected skip breakdown: %+v", reasonCounts)
	}
}

func TestParseReader_RejectsUnsupportedSchemaVAndOversizedLine(t *testing.T) {
	if _, err := ParseReader(strings.NewReader(`{"actor":"tenant_a","method":"GET","url":"/a","status":200,"schema_v":2}`+"\n"), ParseOptions{}); err == nil {
		t.Fatalf("expected error for schema_v 2")
	}

	oversized := `{"actor":"tenant_a","method":"GET","url":"/a","status":200,"res_body":"` + strings.Repeat("a", MaxLineBytes+100) + `"}`
	if _, err := ParseReader(strings.NewReader(oversized), ParseOptions{}); err == nil {
		t.Fatalf("expected error for line exceeding MaxLineBytes")
	}
}

func TestParseReader_MutationEmptyAndNonJSONResponsesEligible(t *testing.T) {
	cfg := testConfigForTrace(t)
	ndjson := strings.Join([]string{
		`{"actor":"tenant_a","method":"PUT","url":"/api/v1/items/7","status":200,"res_headers":{"Content-Type":"text/plain"},"res_body":"OK"}`,
		`{"actor":"tenant_a","method":"PATCH","url":"/api/v1/items/7","status":201,"res_headers":{"Content-Type":"text/html; charset=utf-8"},"res_body":"<h1>updated</h1>"}`,
		`{"actor":"tenant_a","method":"DELETE","url":"/api/v1/items/7","status":200}`,
		`{"actor":"tenant_a","method":"DELETE","url":"/api/v1/items/8","status":204,"res_body":null}`,
		`{"actor":"tenant_a","method":"PATCH","url":"/api/v1/items/9","status":200,"res_headers":{"Content-Type":"application/json"},"res_body":{"id":9,"updated":true}}`,
		`{"actor":"tenant_a","method":"GET","url":"/api/v1/export","status":200,"res_headers":{"Content-Type":"text/plain"},"res_body":"plain-get"}`,
		`{"actor":"tenant_a","method":"POST","url":"/api/v1/export","status":200,"res_headers":{"Content-Type":"text/csv"},"res_body":"a,b\n1,2"}`,
	}, "\n")

	res, err := ParseReader(strings.NewReader(ndjson), ParseOptions{Config: cfg, StrictSecrets: true})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(res.Records) != 5 {
		t.Fatalf("expected 5 eligible records (4 non-JSON/empty mutations + 1 JSON mutation), got %d (%+v)", len(res.Records), res.Records)
	}
	for i := 0; i < 4; i++ {
		if len(res.Records[i].ResLeaves) != 0 {
			t.Fatalf("expected empty ResLeaves for non-JSON/empty mutation record %d, got %+v", i, res.Records[i].ResLeaves)
		}
	}
	if len(res.Records[4].ResLeaves) != 2 {
		t.Fatalf("expected 2 flattened leaves for JSON PATCH, got %+v", res.Records[4].ResLeaves)
	}
	if len(res.Skipped) != 2 {
		t.Fatalf("expected 2 skipped records (GET text/plain + POST text/csv), got %+v", res.Skipped)
	}
	for _, s := range res.Skipped {
		if s.Reason != SkipReasonNonJSONPayload {
			t.Fatalf("expected %s, got %+v", SkipReasonNonJSONPayload, s)
		}
	}
}
