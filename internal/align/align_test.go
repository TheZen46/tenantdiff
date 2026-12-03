// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package align

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/TheZen46/tenantdiff/internal/config"
	"github.com/TheZen46/tenantdiff/internal/trace"
)

func mustRecord(t *testing.T, actor, method, rawURL string, status int, leaves []trace.JSONLeaf, routeHint string, seq int) trace.Record {
	t.Helper()
	u, err := trace.ParseRawURL(rawURL, "", "http://127.0.0.1:8080")
	if err != nil {
		t.Fatalf("ParseRawURL(%q): %v", rawURL, err)
	}
	return trace.Record{
		Line:      seq,
		Actor:     actor,
		Method:    method,
		URL:       u,
		Status:    status,
		ResLeaves: leaves,
		RouteHint: trace.NormalizeRouteHint(routeHint),
		Seq:       seq,
		SchemaV:   1,
	}
}

func alignTestConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg, err := config.ParseConfig([]byte(`
schema_version: 1
target:
  base_url: http://127.0.0.1:8080
actors:
  tenant_a:
    tenant: acme
    role: admin
    verify_url: /api/me
    context:
      Host: acme.local
      X-Tenant-ID: org-acme
    auth:
      env:
        Authorization: { var: TOK_A }
  tenant_b:
    tenant: globex
    role: user
    verify_url: /api/me
    context:
      Host: globex.local
      X-Tenant-ID: org-globex
    auth:
      env:
        Authorization: { var: TOK_B }
tenant_context:
  headers: ["Host", "X-Tenant-ID"]
  query_keys: ["org"]
  path_slots: ["org_slug"]
  values:
    org_slug:
      tenant_a: "acme"
      tenant_b: "globex"
canaries:
  tenant_a: ["canary-secret-acme"]
policy:
  shared_endpoints:
    - "GET /plans"
  admin_only:
    - "GET /admin/audit"
`))
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}
	return cfg
}

func TestAlign_FourStageCascadeAndLiteralPreservation(t *testing.T) {
	cfg := alignTestConfig(t)
	uuid := "550e8400-e29b-41d4-a716-446655440000"
	ulid := "01ARZ3NDEKTSV4RRFFQ69G5FAV"
	hexTok := "deadbeefcafebabe"

	traceA := []trace.Record{
		mustRecord(t, "tenant_a", "GET", "/users/me", 200, []trace.JSONLeaf{{Path: "$.id", Value: "1"}}, "", 1),
		mustRecord(t, "tenant_a", "GET", "/plans?page=2&sort=asc&tier=pro", 200, []trace.JSONLeaf{{Path: "$.plan", Value: "pro"}}, "", 2),
		mustRecord(t, "tenant_a", "GET", "/users/"+uuid, 200, []trace.JSONLeaf{{Path: "$.id", Value: uuid}}, "", 3),
		mustRecord(t, "tenant_a", "GET", "/reports/"+ulid, 200, []trace.JSONLeaf{{Path: "$.id", Value: ulid}}, "", 4),
		mustRecord(t, "tenant_a", "GET", "/tokens/"+hexTok, 200, []trace.JSONLeaf{{Path: "$.id", Value: hexTok}}, "", 5),
		mustRecord(t, "tenant_a", "GET", "/custom/alpha-slug", 200, []trace.JSONLeaf{{Path: "$.ok", Value: "true"}}, "GET /custom/:slug", 6),
		mustRecord(t, "tenant_a", "GET", "/orgs/acme/invoices/42", 200, []trace.JSONLeaf{{Path: "$.id", Value: "42"}}, "", 7),
		mustRecord(t, "tenant_a", "GET", "/api/v1/items", 200, []trace.JSONLeaf{{Path: "$.ok", Value: "true"}}, "", 8),
		mustRecord(t, "tenant_a", "GET", "/admin/audit", 200, []trace.JSONLeaf{{Path: "$.log", Value: "x"}}, "", 9),
	}
	traceB := []trace.Record{
		mustRecord(t, "tenant_b", "GET", "/users/me", 200, []trace.JSONLeaf{{Path: "$.id", Value: "2"}}, "", 1),
		mustRecord(t, "tenant_b", "GET", "/plans?page=1&tier=pro", 200, []trace.JSONLeaf{{Path: "$.plan", Value: "pro"}}, "", 2),
		mustRecord(t, "tenant_b", "GET", "/users/660e8400-e29b-41d4-a716-446655440001", 200, []trace.JSONLeaf{{Path: "$.id", Value: "b"}}, "", 3),
		mustRecord(t, "tenant_b", "GET", "/orgs/globex/invoices/99", 200, []trace.JSONLeaf{{Path: "$.id", Value: "99"}}, "", 4),
	}

	res := Align(traceA, traceB, Options{Config: cfg, SourceActor: "tenant_a", MaxPerTemplate: 1})
	byKey := make(map[string]AlignedGroup, len(res.Groups))
	for _, g := range res.Groups {
		byKey[g.Method+" "+g.RouteTemplate] = g
	}

	// Literal endpoints stay literal and in LaneSharedLiteral; /users/me did NOT collapse with /users/{id}.
	if g := byKey["GET /users/me"]; g.Lane != LaneSharedLiteral || g.MatchSource != MatchExactLiteral {
		t.Fatalf("expected /users/me in LaneSharedLiteral exact_literal, got %+v", g)
	}
	if g := byKey["GET /plans"]; g.Lane != LaneSharedLiteral || !g.IsSharedPolicy || g.QuerySemKey != "tier" {
		t.Fatalf("expected /plans shared_policy and QuerySemKey=tier (page/sort ignored), got %+v", g)
	}
	if g := byKey["GET /users/{id}"]; g.Lane != LaneTwinMatched || g.MatchSource != MatchRegexID {
		t.Fatalf("expected /users/{id} twin_matched regex_id, got %+v", g)
	}
	if _, ok := byKey["GET /reports/{id}"]; !ok {
		t.Fatalf("expected ULID route normalized to /reports/{id}")
	}
	if _, ok := byKey["GET /tokens/{id}"]; !ok {
		t.Fatalf("expected >=8 hex route normalized to /tokens/{id}")
	}
	if g, ok := byKey["GET /custom/{slug}"]; !ok || g.MatchSource != MatchRouteHint {
		t.Fatalf("expected route_hint /custom/{slug}, got ok=%v %+v", ok, g)
	}
	if g, ok := byKey["GET /orgs/{org_slug}/invoices/{id}"]; !ok || g.Lane != LaneTwinMatched {
		t.Fatalf("expected tenant_context + regex template /orgs/{org_slug}/invoices/{id}, got ok=%v %+v", ok, g)
	}
	if g, ok := byKey["GET /api/v1/items"]; !ok || g.MatchSource != MatchStaticPath {
		t.Fatalf("expected /api/v1/items preserved verbatim without collapsing v1 or items, got ok=%v %+v", ok, g)
	}
	if g := byKey["GET /admin/audit"]; !g.IsAdminOnly || g.Lane != LaneAOnlyBFLA {
		t.Fatalf("expected /admin/audit IsAdminOnly in LaneAOnlyBFLA, got %+v", g)
	}
}

func TestAlign_DeterministicK1PriorityAndOrderIndependence(t *testing.T) {
	cfg := alignTestConfig(t)
	rPlainLow := mustRecord(t, "tenant_a", "GET", "/invoices/1", 200, []trace.JSONLeaf{{Path: "$.id", Value: "1"}}, "", 1)
	rDenseHigh := mustRecord(t, "tenant_a", "GET", "/invoices/2", 200, []trace.JSONLeaf{
		{Path: "$.id", Value: "2"}, {Path: "$.owner", Value: "acme"}, {Path: "$.status", Value: "paid"},
	}, "", 2)
	rCanary := mustRecord(t, "tenant_a", "GET", "/invoices/3", 200, []trace.JSONLeaf{
		{Path: "$.id", Value: "3"}, {Path: "$.note", Type: trace.LeafString, Value: "canary-secret-acme"},
	}, "", 3)
	rCanary.ResBody = json.RawMessage(`{"id":3,"note":"canary-secret-acme"}`)

	rPairMutTarget := mustRecord(t, "tenant_a", "GET", "/invoices/4", 200, []trace.JSONLeaf{{Path: "$.id", Value: "4"}}, "", 4)
	rMut := mustRecord(t, "tenant_a", "PATCH", "/invoices/4", 200, nil, "", 5)

	forward := []trace.Record{rPlainLow, rDenseHigh, rCanary, rPairMutTarget, rMut}
	reversed := []trace.Record{rMut, rPairMutTarget, rCanary, rDenseHigh, rPlainLow}

	res1 := Align(forward, nil, Options{Config: cfg, SourceActor: "tenant_a", MaxPerTemplate: 1})
	res2 := Align(reversed, nil, Options{Config: cfg, SourceActor: "tenant_a", MaxPerTemplate: 1})

	if len(res1.Groups) != len(res2.Groups) {
		t.Fatalf("order changed group count: %d vs %d", len(res1.Groups), len(res2.Groups))
	}
	var getGroup AlignedGroup
	for i := range res1.Groups {
		if res1.Groups[i].Representatives[0].URL.Raw != res2.Groups[i].Representatives[0].URL.Raw {
			t.Fatalf("nondeterministic representative on index %d: %s vs %s",
				i, res1.Groups[i].Representatives[0].URL.Raw, res2.Groups[i].Representatives[0].URL.Raw)
		}
		if res1.Groups[i].Method == "GET" && res1.Groups[i].RouteTemplate == "/invoices/{id}" {
			getGroup = res1.Groups[i]
		}
	}
	if getGroup.Representatives[0].URL.EscapedPath != "/invoices/3" {
		t.Fatalf("expected canary hit /invoices/3 selected for K=1, got %s", getGroup.Representatives[0].URL.EscapedPath)
	}

	// Without canary records, paired mutation beats higher JSON leaf density.
	noCanary := []trace.Record{rPlainLow, rDenseHigh, rPairMutTarget, rMut}
	resNoCanary := Align(noCanary, nil, Options{Config: cfg, SourceActor: "tenant_a", MaxPerTemplate: 1})
	for _, g := range resNoCanary.Groups {
		if g.Method == "GET" && g.RouteTemplate == "/invoices/{id}" {
			if g.Representatives[0].URL.EscapedPath != "/invoices/4" {
				t.Fatalf("expected paired-mutation record /invoices/4 to win over leaf density, got %s", g.Representatives[0].URL.EscapedPath)
			}
		}
	}
}

func TestGenerateVectors_HybridSwapAndOwnResourceGuard(t *testing.T) {
	cfg := alignTestConfig(t)
	src := mustRecord(t, "tenant_a", "GET", "/orgs/acme/invoices/42?org=acme&view=full", 200, []trace.JSONLeaf{{Path: "$.id", Value: "42"}}, "", 1)
	twin := mustRecord(t, "tenant_b", "GET", "/orgs/globex/invoices/99?org=globex&view=full", 200, []trace.JSONLeaf{{Path: "$.id", Value: "99"}}, "", 1)

	vecs := GenerateVectors(src, &twin, "tenant_a", "tenant_b", cfg)
	if len(vecs) < 3 || len(vecs) > 4 {
		t.Fatalf("expected 3..4 deterministic vectors, got %d (%+v)", len(vecs), vecs)
	}
	var hasPure, hasParentBLeafA, hasSpoofed bool
	for _, v := range vecs {
		switch v.Kind {
		case VectorPureForeign:
			hasPure = v.Host == "globex.local" && v.EscapedPath == "/orgs/acme/invoices/42"
		case VectorParentBLeafA:
			hasParentBLeafA = v.Host == "globex.local" && v.EscapedPath == "/orgs/globex/invoices/42" && strings.Contains(v.RawQuery, "org=globex")
		case VectorTransportSplitBrain:
			if v.ContextMode == ContextSpoofedSource {
				hasSpoofed = v.Host == "acme.local" && v.Headers["X-Tenant-ID"] == "org-acme" && v.EscapedPath == "/orgs/acme/invoices/42"
			}
		}
	}
	if !hasPure || !hasParentBLeafA || !hasSpoofed {
		t.Fatalf("missing expected Hybrid-Swap vectors: pure=%v parentBLeafA=%v spoofed=%v (%+v)", hasPure, hasParentBLeafA, hasSpoofed, vecs)
	}

	// Guard: /orgs/acme/settings has NO leaf after org_slug, so Parent-B/Leaf-A must NOT mutate to /orgs/globex/settings.
	settingsSrc := mustRecord(t, "tenant_a", "GET", "/orgs/acme/settings", 200, []trace.JSONLeaf{{Path: "$.name", Value: "acme"}}, "", 2)
	settingsVecs := GenerateVectors(settingsSrc, nil, "tenant_a", "tenant_b", cfg)
	for _, v := range settingsVecs {
		if v.Kind == VectorParentBLeafA {
			t.Fatalf("guard failed: emitted ParentBLeafA without downstream leaf: %+v", v)
		}
	}
}

func TestPairMutations_AntiFilterAPIGuard(t *testing.T) {
	getNoQuery := mustRecord(t, "tenant_a", "GET", "/items/7", 200, []trace.JSONLeaf{{Path: "$.id", Value: "7"}}, "", 1)
	getFieldsRich := mustRecord(t, "tenant_a", "GET", "/items/7?fields=*", 200, []trace.JSONLeaf{
		{Path: "$.id", Value: "7"},
		{Path: "$.title", Type: trace.LeafString, Value: "Widget"},
		{Path: "$.notes", Type: trace.LeafString, Value: "Private"},
	}, "", 2)
	patchNoQuery := mustRecord(t, "tenant_a", "PATCH", "/items/7/", 200, nil, "", 3)

	// PostgREST filter-API case: write has query ?id=eq.42 -> must pair ONLY with exact matching GET query.
	getFilter99 := mustRecord(t, "tenant_a", "GET", "/rest/items?id=eq.99", 200, []trace.JSONLeaf{{Path: "$[0].name", Type: trace.LeafString, Value: "ninety-nine"}}, "", 4)
	getFilter42 := mustRecord(t, "tenant_a", "GET", "/rest/items?id=eq.42", 200, []trace.JSONLeaf{{Path: "$[0].name", Type: trace.LeafString, Value: "forty-two"}}, "", 5)
	getAll := mustRecord(t, "tenant_a", "GET", "/rest/items", 200, []trace.JSONLeaf{{Path: "$[0].name", Type: trace.LeafString, Value: "all"}}, "", 6)
	patchFilter42 := mustRecord(t, "tenant_a", "PATCH", "/rest/items?id=eq.42", 204, nil, "", 7)
	patchFilterMissing := mustRecord(t, "tenant_a", "PATCH", "/rest/items?id=eq.777", 204, nil, "", 8)
	delAsync := mustRecord(t, "tenant_a", "DELETE", "/items/7", 202, nil, "", 9)

	pairs := PairMutations([]trace.Record{getNoQuery, getFieldsRich, patchNoQuery, getFilter99, getFilter42, getAll, patchFilter42, patchFilterMissing, delAsync})
	if len(pairs) != 4 {
		t.Fatalf("expected 4 mutation pairs, got %d", len(pairs))
	}
	if !pairs[0].Paired || pairs[0].ReadBack.URL.Raw != getFieldsRich.URL.Raw {
		t.Fatalf("expected queryless PATCH /items/7/ paired with richer GET ?fields=*, got %+v", pairs[0])
	}
	if !pairs[1].Paired || pairs[1].ReadBack.URL.Raw != getFilter42.URL.Raw {
		t.Fatalf("expected PostgREST PATCH ?id=eq.42 paired strictly with GET ?id=eq.42, got %+v", pairs[1])
	}
	if pairs[2].Paired || pairs[2].UnpairedReason != "query-filter-mismatch" {
		t.Fatalf("expected PostgREST PATCH ?id=eq.777 rejected with query-filter-mismatch, got %+v", pairs[2])
	}
	if pairs[3].Paired || pairs[3].UnpairedReason != "async-202-unsupported" {
		t.Fatalf("expected DELETE 202 rejected with async-202-unsupported, got %+v", pairs[3])
	}
}

func TestPairMutations_SubActionParentMatchAndCollectionPostExcluded(t *testing.T) {
	getItem := mustRecord(t, "tenant_a", "GET", "/api/items/42", 200, []trace.JSONLeaf{
		{Path: "$.id", Type: trace.LeafNumber, Value: "42"},
		{Path: "$.status", Type: trace.LeafString, Value: "active"},
	}, "", 1)
	postArchive := mustRecord(t, "tenant_a", "POST", "/api/items/42/archive", 200, nil, "", 2)
	postCollection := mustRecord(t, "tenant_a", "POST", "/api/items", 201, nil, "", 3)
	postSubWithQueryMismatch := mustRecord(t, "tenant_a", "POST", "/api/items/42/publish?scope=full", 200, nil, "", 4)
	putSubStatus := mustRecord(t, "tenant_a", "PUT", "/api/items/42/status", 200, nil, "", 5)

	pairs := PairMutations([]trace.Record{getItem, postArchive, postCollection, postSubWithQueryMismatch, putSubStatus})
	if len(pairs) != 3 {
		t.Fatalf("expected 3 pairs (POST collection ignored), got %d: %+v", len(pairs), pairs)
	}
	if !pairs[0].Paired || !pairs[0].IsSubAction || pairs[0].ReadBack.URL.EscapedPath != "/api/items/42" {
		t.Fatalf("expected POST /api/items/42/archive paired to parent GET with IsSubAction=true, got %+v", pairs[0])
	}
	if pairs[1].Paired || !pairs[1].IsSubAction || pairs[1].UnpairedReason != "query-filter-mismatch" {
		t.Fatalf("expected sub-action with unmatched query rejected with query-filter-mismatch, got %+v", pairs[1])
	}
	if !pairs[2].Paired || !pairs[2].IsSubAction || pairs[2].ReadBack.URL.EscapedPath != "/api/items/42" {
		t.Fatalf("expected PUT /api/items/42/status fallback to parent GET, got %+v", pairs[2])
	}
}
