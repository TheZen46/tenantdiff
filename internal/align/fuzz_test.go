// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package align

import (
	"strings"
	"testing"

	"github.com/TheZen46/tenantdiff/internal/config"
	"github.com/TheZen46/tenantdiff/internal/trace"
)

func FuzzNormalizeTemplate(f *testing.F) {
	f.Add("/orgs/acme/invoices/42", "/orgs/{org_slug}/invoices/{id}", "GET", "tenant_a")
	f.Add("/api/v1/users/550e8400-e29b-41d4-a716-446655440000/profile", "", "GET", "tenant_b")
	f.Add("/items/999?filter=active&page=2", "", "POST", "tenant_a")

	cfg, err := config.ParseConfig([]byte(`
schema_version: 1
target: { base_url: http://127.0.0.1:8080 }
actors:
  tenant_a: { tenant: acme, auth: { env: { Authorization: { var: A } } } }
  tenant_b: { tenant: globex, auth: { env: { Authorization: { var: B } } } }
tenant_context:
  path_slots: ["org_slug"]
  values:
    org_slug:
      tenant_a: acme
      tenant_b: globex
canaries:
  tenant_a: ["canary-fuzz-123"]
`))
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(t *testing.T, rawPath, hint, method, actor string) {
		if len(rawPath) > 512 || len(hint) > 256 || len(method) > 16 || len(actor) > 32 {
			return
		}
		if !strings.HasPrefix(rawPath, "/") {
			rawPath = "/" + rawPath
		}
		parsed, err := trace.ParseRawURL(rawPath, "", cfg.Target.BaseURL)
		if err != nil {
			return
		}
		rec := trace.Record{
			Actor:     actor,
			Method:    strings.ToUpper(strings.TrimSpace(method)),
			RouteHint: trace.NormalizeRouteHint(hint),
			URL:       parsed,
			Status:    200,
			ResLeaves: []trace.JSONLeaf{{Path: "$.id", Type: trace.LeafNumber, Value: "1"}},
		}
		tmpl, src := normalizeRouteTemplate(rec, nil, orderedSlots(cfg), cfg)
		if !strings.HasPrefix(tmpl, "/") {
			t.Fatalf("template missing leading slash: %q (src=%s)", tmpl, src)
		}
	})
}
