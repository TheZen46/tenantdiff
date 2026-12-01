// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package trace

import "testing"

func TestFlattenJSON_Preserves64BitIntegersAboveFloat53(t *testing.T) {
	rawA := []byte(`{"snowflake_id": 9007199254740992, "nested": {"ok": true, "note": null}, "items": [{"code": "B"}, {"code": "A"}]}`)
	rawB := []byte(`{"snowflake_id": 9007199254740993, "nested": {"ok": true, "note": null}, "items": [{"code": "B"}, {"code": "A"}]}`)

	leavesA, err := FlattenJSON(rawA)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	leavesB, err := FlattenJSON(rawB)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var idA, idB string
	for _, l := range leavesA {
		if l.Path == "$.snowflake_id" {
			idA = l.Value
		}
	}
	for _, l := range leavesB {
		if l.Path == "$.snowflake_id" {
			idB = l.Value
		}
	}
	if idA != "9007199254740992" || idB != "9007199254740993" || idA == idB {
		t.Fatalf("64-bit integer precision lost: idA=%q idB=%q", idA, idB)
	}

	// Deterministic lexicographical path order check.
	if leavesA[0].Path != "$.items[*].code" {
		t.Fatalf("expected deterministic sorted first path $.items[*].code, got %q", leavesA[0].Path)
	}
}

func TestFlattenJSON_RejectsTrailingTokens(t *testing.T) {
	if _, err := FlattenJSON([]byte(`{"a":1}{"b":2}`)); err == nil {
		t.Fatalf("expected error on trailing JSON tokens")
	}
}
