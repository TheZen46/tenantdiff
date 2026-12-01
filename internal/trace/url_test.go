// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package trace

import "testing"

func TestParseRawURL_PreservesEncodingTrailingSlashAndQueryOrder(t *testing.T) {
	u1, err := ParseRawURL("/api/v1/items/abc%2Fdef%2B1/?tag=b&tag=a&flag&empty=", "acme.local:8080", "http://127.0.0.1:8080")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if u1.Host != "acme.local:8080" || u1.Scheme != "http" {
		t.Fatalf("unexpected host/scheme: %+v", u1)
	}
	if u1.EscapedPath != "/api/v1/items/abc%2Fdef%2B1/" {
		t.Fatalf("expected EscapedPath preserved verbatim, got %q", u1.EscapedPath)
	}
	if u1.NormalizedPathNoTrailing != "/api/v1/items/abc%2Fdef%2B1" {
		t.Fatalf("unexpected NormalizedPathNoTrailing: %q", u1.NormalizedPathNoTrailing)
	}
	if u1.RawQuery != "tag=b&tag=a&flag&empty=" {
		t.Fatalf("expected RawQuery order preserved, got %q", u1.RawQuery)
	}
	if len(u1.QueryParams) != 4 || u1.QueryParams[2].HasEquals || !u1.QueryParams[3].HasEquals {
		t.Fatalf("unexpected QueryParams parsed: %+v", u1.QueryParams)
	}

	// PostgREST filter operator preservation & canonical query equivalence.
	pg1, err := ParseRawURL("/items?id=eq.42&and=(a.gt.1,b.lt.5)", "", "http://127.0.0.1:3000")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	pg2, err := ParseRawURL("/items?and=(a.gt.1,b.lt.5)&id=eq.42", "", "http://127.0.0.1:3000")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pg1.RawQuery == pg2.RawQuery {
		t.Fatalf("expected RawQuery to keep original order")
	}
	if pg1.CanonicalQueryKey != pg2.CanonicalQueryKey {
		t.Fatalf("expected CanonicalQueryKey to match: %q vs %q", pg1.CanonicalQueryKey, pg2.CanonicalQueryKey)
	}
}

func TestParseRawURL_StripsFragmentAndRejectsUserinfo(t *testing.T) {
	u, err := ParseRawURL("https://api.example.com/v1/users/1#section", "", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if u.Raw != "https://api.example.com/v1/users/1" {
		t.Fatalf("expected fragment stripped, got %q", u.Raw)
	}

	if _, err := ParseRawURL("http://user:pass@127.0.0.1:8080/a", "", ""); err == nil {
		t.Fatalf("expected error on URL userinfo")
	}
}

func TestNormalizeRouteHint(t *testing.T) {
	got := NormalizeRouteHint(" /api/v1/orgs/:orgId/docs/:docId ")
	if got != "/api/v1/orgs/{orgId}/docs/{docId}" {
		t.Fatalf("unexpected normalized route_hint: %q", got)
	}
}
