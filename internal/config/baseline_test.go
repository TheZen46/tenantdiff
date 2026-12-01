// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"path/filepath"
	"testing"
)

func TestComputeBaselineFingerprint_FieldSensitiveAndDeterministic(t *testing.T) {
	fp1 := ComputeBaselineFingerprint(
		"TD002",
		"get",
		"/api/v1/users/{id}",
		"tenant_a",
		"tenant_b",
		"native_context",
		[]string{"$.display_name", "$.avatar_url", "$.display_name"},
	)
	fp2 := ComputeBaselineFingerprint(
		"TD002",
		"GET",
		"/api/v1/users/{id}",
		"tenant_a",
		"tenant_b",
		"native_context",
		[]string{"$.avatar_url", "$.display_name"},
	)
	if fp1 != fp2 {
		t.Fatalf("expected identical fingerprint regardless of input order/duplicates: %s vs %s", fp1, fp2)
	}
	if !baselineFingerprintPattern.MatchString(fp1) {
		t.Fatalf("unexpected fingerprint format %q", fp1)
	}

	// Anti-regression invariant: adding 1 newly leaked field MUST invalidate suppression.
	fpWithNewField := ComputeBaselineFingerprint(
		"TD002",
		"GET",
		"/api/v1/users/{id}",
		"tenant_a",
		"tenant_b",
		"native_context",
		[]string{"$.avatar_url", "$.display_name", "$.tax_id"},
	)
	if fpWithNewField == fp1 {
		t.Fatalf("expected adding $.tax_id to produce a new fingerprint")
	}
}

func TestLoadBaseline_MissingFileReturnsEmptyValid(t *testing.T) {
	b, err := LoadBaseline(filepath.Join(t.TempDir(), "does-not-exist.json"))
	if err != nil {
		t.Fatalf("expected nil error on missing baseline, got %v", err)
	}
	if b.SchemaVersion != 1 || len(b.Entries) != 0 {
		t.Fatalf("expected empty v1 baseline, got %+v", b)
	}
}

func TestParseBaseline_ValidAndRejections(t *testing.T) {
	fp := ComputeBaselineFingerprint("TD001", "GET", "/api/v1/profiles/{id}", "tenant_a", "tenant_b", "native_context", []string{"$.name"})
	validJSON := fmt.Sprintf(`{
  "schema_version": 1,
  "entries": [
    {
      "fingerprint": %q,
      "rule_id": "TD001",
      "method": "GET",
      "route_template": "/api/v1/profiles/{id}",
      "source_actor": "tenant_a",
      "probe_actor": "tenant_b",
      "probe_context_mode": "native_context",
      "leaked_fields": ["$.name"],
      "reason": "Public display name shared across workspaces by design",
      "created_at": "2026-12-01T12:00:00Z"
    }
  ]
}`, fp)

	b, err := ParseBaseline([]byte(validJSON))
	if err != nil {
		t.Fatalf("expected valid baseline, got %v", err)
	}
	if _, ok := b.Lookup(fp); !ok {
		t.Fatalf("expected lookup hit for %s", fp)
	}

	// Reject v0.2 expires_at field.
	v02JSON := fmt.Sprintf(`{
  "schema_version": 1,
  "entries": [
    {
      "fingerprint": %q,
      "rule_id": "TD001",
      "method": "GET",
      "route_template": "/api/v1/profiles/{id}",
      "source_actor": "tenant_a",
      "probe_actor": "tenant_b",
      "probe_context_mode": "native_context",
      "leaked_fields": ["$.name"],
      "reason": "Temporary exception with v0.2 field",
      "created_at": "2026-12-01T12:00:00Z",
      "expires_at": "2027-01-01"
    }
  ]
}`, fp)
	if _, err := ParseBaseline([]byte(v02JSON)); !HasCode(err, ErrCodeV02FieldRejected) {
		t.Fatalf("expected %s for expires_at, got %v", ErrCodeV02FieldRejected, err)
	}

	// Reject duplicate fingerprints.
	dupJSON := fmt.Sprintf(`{
  "schema_version": 1,
  "entries": [
    {
      "fingerprint": %q,
      "rule_id": "TD001",
      "method": "GET",
      "route_template": "/a",
      "source_actor": "tenant_a",
      "probe_actor": "tenant_b",
      "probe_context_mode": "native_context",
      "leaked_fields": [],
      "reason": "First valid reason",
      "created_at": "2026-12-01T12:00:00Z"
    },
    {
      "fingerprint": %q,
      "rule_id": "TD001",
      "method": "GET",
      "route_template": "/a",
      "source_actor": "tenant_a",
      "probe_actor": "tenant_b",
      "probe_context_mode": "native_context",
      "leaked_fields": [],
      "reason": "Duplicate fingerprint",
      "created_at": "2026-12-01T12:00:00Z"
    }
  ]
}`, fp, fp)
	if _, err := ParseBaseline([]byte(dupJSON)); !HasCode(err, ErrCodeBaselineDuplicate) {
		t.Fatalf("expected %s, got %v", ErrCodeBaselineDuplicate, err)
	}
}
