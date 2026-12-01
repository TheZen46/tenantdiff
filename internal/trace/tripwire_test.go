// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package trace

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSecretTripwire_DetectsAndRedactsWithoutLeakingSecretBytes(t *testing.T) {
	secretJWT := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	secretAWS := "AKIAIOSFODNN7EXAMPLE"
	secretGH := "ghp_1234567890abcdefghij1234567890"
	secretStripe := "sk_live_51H1234567890abcdef"
	secretPass := "SuperSecretPassphrase99!"

	line := `{"actor":"tenant_a","method":"POST","url":"/api/v1/items?access_token=` + secretAWS + `&ok=1","status":200,` +
		`"req_headers":{"Authorization":"Bearer ` + secretJWT + `","X-API-Key":"` + secretGH + `","Accept":"application/json"},` +
		`"res_headers":{"Set-Cookie":"sid=xyz","Content-Type":"application/json"},` +
		`"req_body":{"password":"` + secretPass + `","stripe":"` + secretStripe + `","title":"clean-title"},` +
		`"res_body":{"id":10}}`

	// Strict mode must return SecretTripwireError without leaking raw secret bytes.
	resStrict, err := ParseReader(strings.NewReader(line+"\n"), ParseOptions{StrictSecrets: true})
	if err == nil {
		t.Fatalf("expected SecretTripwireError in strict mode")
	}
	errMsg := err.Error()
	for _, secret := range []string{secretJWT, secretAWS, secretGH, secretStripe, secretPass, "sid=xyz"} {
		if strings.Contains(errMsg, secret) {
			t.Fatalf("error message leaked raw secret %q: %s", secret, errMsg)
		}
	}
	if len(resStrict.TripwireHits) < 6 {
		t.Fatalf("expected >= 6 tripwire hits, got %d (%+v)", len(resStrict.TripwireHits), resStrict.TripwireHits)
	}

	// Non-strict mode strips raw secrets in RAM.
	resWarn, err := ParseReader(strings.NewReader(line+"\n"), ParseOptions{StrictSecrets: false})
	if err != nil {
		t.Fatalf("unexpected error in non-strict mode: %v", err)
	}
	if len(resWarn.Records) != 1 {
		t.Fatalf("expected 1 record, got %d", len(resWarn.Records))
	}
	rec := resWarn.Records[0]
	if _, exists := rec.ReqHeaders["authorization"]; exists {
		t.Fatalf("expected authorization stripped from ReqHeaders")
	}
	if _, exists := rec.ResHeaders["set-cookie"]; exists {
		t.Fatalf("expected set-cookie stripped from ResHeaders")
	}
	if rec.ReqHeaders["accept"] != "application/json" {
		t.Fatalf("expected non-secret header Accept preserved, got %+v", rec.ReqHeaders)
	}
	recBytes, _ := json.Marshal(rec)
	for _, secret := range []string{secretJWT, secretAWS, secretGH, secretStripe, secretPass, "sid=xyz"} {
		if strings.Contains(string(recBytes), secret) {
			t.Fatalf("redacted record still contains secret %q", secret)
		}
	}
}

func TestSecretTripwire_CatchesSecretsEvenOnSkipped401AndLoginLines(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjoiYSJ9.abcDEF1234567890"
	lines := `{"actor":"tenant_a","method":"POST","url":"/login","status":401,"req_headers":{"Authorization":"Bearer ` + jwt + `"},"req_body":{"password":"hunter22"}}` + "\n"

	res, err := ParseReader(strings.NewReader(lines), ParseOptions{StrictSecrets: true})
	if err == nil {
		t.Fatalf("expected SecretTripwireError even on skipped /login 401 line")
	}
	if len(res.TripwireHits) < 2 {
		t.Fatalf("expected hits on both Authorization and password, got %+v", res.TripwireHits)
	}
}

func TestRedactRawURL_PreservesEncodingAndPassesStrictTripwire(t *testing.T) {
	raw := "/api/v1/items%2Factive/?access_token=AKIAIOSFODNN7EXAMPLE&filter=a+b&flag&flag2=&note=sk_live_51H1234567890abcdef&api_key=rawkey#frag"
	redacted, changed := RedactRawURL(raw)
	if !changed {
		t.Fatalf("expected RedactRawURL to report changed=true")
	}
	expected := "/api/v1/items%2Factive/?filter=a+b&flag&flag2=&note=[REDACTED]"
	if redacted != expected {
		t.Fatalf("expected %q, got %q", expected, redacted)
	}

	// Ensure clean URL is returned unmodified with changed=false.
	cleanURL := "/api/v1/items%2Factive/?filter=a+b&flag&flag2="
	unchanged, wasChanged := RedactRawURL(cleanURL)
	if wasChanged || unchanged != cleanURL {
		t.Fatalf("expected clean URL unchanged, got %q (changed=%v)", unchanged, wasChanged)
	}

	// Round-trip through ParseReader in StrictSecrets mode must yield 0 TripwireHits.
	wireLine := `{"actor":"tenant_a","method":"GET","url":` + string(mustMarshalJSON(t, redacted)) + `,"status":200,"res_body":{"ok":true}}` + "\n"
	res, err := ParseReader(strings.NewReader(wireLine), ParseOptions{StrictSecrets: true})
	if err != nil {
		t.Fatalf("expected StrictSecrets pass on redacted URL, got %v", err)
	}
	if len(res.TripwireHits) != 0 || len(res.Records) != 1 {
		t.Fatalf("expected 0 tripwire hits and 1 record, got hits=%+v recs=%d", res.TripwireHits, len(res.Records))
	}
}

func mustMarshalJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	return b
}
