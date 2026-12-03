// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheZen46/tenantdiff/internal/config"
)

// TestHelperAcquireProcess acts as a portable cross-platform acquire binary when GO_WANT_HELPER_PROCESS=1.
func TestHelperAcquireProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	mode := os.Getenv("ACQUIRE_TEST_MODE")
	var req acquireInput
	if raw, err := io.ReadAll(os.Stdin); err == nil {
		_ = json.Unmarshal(raw, &req)
	}
	slot := os.Getenv("TENANTDIFF_ACTOR_SLOT")
	switch mode {
	case "ok":
		resp := acquireOutput{
			SchemaVersion:   "1.0",
			Headers:         map[string]string{"X-Token": "tok-" + slot},
			Cookies:         []acquireCookie{{Name: "sid", Value: "cookie-" + slot}},
			HostOverride:    slot + ".local",
			HealthcheckPath: "/api/me",
		}
		_ = json.NewEncoder(os.Stdout).Encode(resp)
		os.Exit(0)
	case "sleep":
		time.Sleep(2 * time.Second)
		os.Exit(0)
	case "fail":
		_, _ = io.WriteString(os.Stderr, strings.Repeat("e", 5000))
		os.Exit(7)
	case "empty":
		_, _ = io.WriteString(os.Stdout, `{"schema_version":"1.0","headers":{},"cookies":[]}`)
		os.Exit(0)
	case "bad_schema":
		_, _ = io.WriteString(os.Stdout, `{"schema_version":"2.0","headers":{"Authorization":"x"}}`)
		os.Exit(0)
	case "oversized":
		_, _ = io.WriteString(os.Stdout, `{"schema_version":"1.0","headers":{"Authorization":"`+strings.Repeat("a", maxAcquireStdout+100)+`"}}`)
		os.Exit(0)
	}
	os.Exit(2)
}

func testAcquireConfig(t *testing.T, exe string, timeoutSec int) *config.Config {
	t.Helper()
	yamlCfg := `
schema_version: 1
target:
  base_url: http://127.0.0.1:8080
actors:
  tenant_a:
    tenant: acme
    verify_url: /api/me
    auth:
      env:
        Authorization: { var: TOK_A, prefix: "Bearer " }
  tenant_b:
    tenant: globex
    verify_url: /api/me
    auth:
      acquire: [` + mustQuote(t, exe) + `, "-test.run=^TestHelperAcquireProcess$"]
      acquire_timeout_seconds: ` + intToStr(timeoutSec) + `
canaries:
  tenant_a: ["canary-acme-99"]
`
	cfg, err := config.ParseConfig([]byte(yamlCfg))
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}
	return cfg
}

func TestResolveAll_EnvAndAcquireVariants(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable failed: %v", err)
	}
	cfg := testAcquireConfig(t, exe, 5)
	lookup := func(k string) (string, bool) {
		if k == "TOK_A" {
			return "secret-token-a", true
		}
		return "", false
	}

	// Success case: env + 1-shot acquire assembling static Cookie header without leaking in String().
	baseEnv := append(os.Environ(), "GO_WANT_HELPER_PROCESS=1", "ACQUIRE_TEST_MODE=ok")
	creds, err := ResolveAll(context.Background(), cfg, ResolveOptions{EnvLookup: lookup, BaseEnv: baseEnv})
	if err != nil {
		t.Fatalf("ResolveAll failed: %v", err)
	}
	if creds["tenant_a"].Headers["Authorization"] != "Bearer secret-token-a" {
		t.Fatalf("unexpected tenant_a Authorization header")
	}
	if creds["tenant_b"].Headers["Cookie"] != "sid=cookie-tenant_b" || creds["tenant_b"].HostOverride != "tenant_b.local" {
		t.Fatalf("unexpected tenant_b acquire creds: headers=%v host=%q", creds["tenant_b"].Headers, creds["tenant_b"].HostOverride)
	}
	if strings.Contains(creds["tenant_a"].String()+creds["tenant_b"].String(), "secret-token-a") ||
		strings.Contains(creds["tenant_b"].String(), "cookie-tenant_b") {
		t.Fatalf("Credentials.String leaked raw secret material")
	}

	// Missing env var.
	if _, err := ResolveAll(context.Background(), cfg, ResolveOptions{EnvLookup: func(string) (string, bool) { return "", false }}); !HasCode(err, ErrCodeMissingAuthEnv) {
		t.Fatalf("expected %s, got %v", ErrCodeMissingAuthEnv, err)
	}

	// Acquire failure modes.
	cases := []struct {
		mode string
		code string
		sec  int
	}{
		{"sleep", ErrCodeAcquireTimeout, 1},
		{"fail", ErrCodeAcquireFailed, 5},
		{"empty", ErrCodeAcquireEmptyCreds, 5},
		{"bad_schema", ErrCodeAcquireInvalidOutput, 5},
		{"oversized", ErrCodeAcquireInvalidOutput, 5},
	}
	for _, tc := range cases {
		t.Run(tc.mode, func(t *testing.T) {
			c := testAcquireConfig(t, exe, tc.sec)
			env := append(os.Environ(), "GO_WANT_HELPER_PROCESS=1", "ACQUIRE_TEST_MODE="+tc.mode)
			_, err := ResolveAll(context.Background(), c, ResolveOptions{EnvLookup: lookup, BaseEnv: env})
			if !HasCode(err, tc.code) {
				t.Fatalf("expected %s, got %v", tc.code, err)
			}
			if tc.mode == "fail" && len(err.Error()) > maxAcquireStderr+128 {
				t.Fatalf("expected stderr capped at 4 KiB, got len=%d", len(err.Error()))
			}
		})
	}
}

func TestRunPreflight_HealthIdentityAndStaticClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer tok-a":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Set-Cookie", "rotated=should-be-ignored")
			_, _ = io.WriteString(w, `{"user":"alice","tenant":"acme"}`)
		case "Bearer tok-b":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"user":"bob","tenant":"globex"}`)
		case "Bearer tok-same-as-a":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"user":"alice","tenant":"acme"}`)
		case "Bearer tok-redirect":
			http.Redirect(w, r, "/login", http.StatusFound)
		case "Bearer tok-wall":
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, `<html><form><input type="password" name="p"/></form></html>`)
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer srv.Close()

	cfg, err := config.ParseConfig([]byte(`
schema_version: 1
target:
  base_url: ` + srv.URL + `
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
		t.Fatalf("ParseConfig failed: %v", err)
	}

	client := NewStaticHTTPClient(5*time.Second, false)
	if client.Jar != nil {
		t.Fatalf("expected Jar == nil on static client")
	}

	goodCreds := map[string]*Credentials{
		"tenant_a": {ActorID: "tenant_a", Headers: map[string]string{"Authorization": "Bearer tok-a"}},
		"tenant_b": {ActorID: "tenant_b", Headers: map[string]string{"Authorization": "Bearer tok-b"}},
	}
	rep, err := RunPreflight(context.Background(), PreflightOptions{
		Config: cfg, Credentials: goodCreds, Client: client, SourceActor: "tenant_a",
	})
	if err != nil || len(rep.VerifiedActors) != 2 {
		t.Fatalf("expected preflight success, err=%v rep=%+v", err, rep)
	}

	// Duplicate credentials must fail with PREFLIGHT_DUPLICATE_IDENTITY.
	dupCreds := map[string]*Credentials{
		"tenant_a": goodCreds["tenant_a"],
		"tenant_b": {ActorID: "tenant_b", Headers: map[string]string{"Authorization": "Bearer tok-a"}},
	}
	if _, err := RunPreflight(context.Background(), PreflightOptions{
		Config: cfg, Credentials: dupCreds, Client: client, SourceActor: "tenant_a",
	}); !HasCode(err, ErrCodeDuplicateIdentity) {
		t.Fatalf("expected %s for identical credentials, got %v", ErrCodeDuplicateIdentity, err)
	}

	// Distinct tokens returning identical /api/me payload must fail with PREFLIGHT_DUPLICATE_IDENTITY.
	sameIdentityCreds := map[string]*Credentials{
		"tenant_a": goodCreds["tenant_a"],
		"tenant_b": {ActorID: "tenant_b", Headers: map[string]string{"Authorization": "Bearer tok-same-as-a"}},
	}
	if _, err := RunPreflight(context.Background(), PreflightOptions{
		Config: cfg, Credentials: sameIdentityCreds, Client: client, SourceActor: "tenant_a",
	}); !HasCode(err, ErrCodeDuplicateIdentity) {
		t.Fatalf("expected %s for identical /api/me payload, got %v", ErrCodeDuplicateIdentity, err)
	}

	// Redirect -> /login, 401, and HTML login wall must all fail with PREFLIGHT_AUTH_FAILED.
	for _, tok := range []string{"Bearer tok-redirect", "Bearer tok-wall", "Bearer tok-expired"} {
		bad := map[string]*Credentials{
			"tenant_a": goodCreds["tenant_a"],
			"tenant_b": {ActorID: "tenant_b", Headers: map[string]string{"Authorization": tok}},
		}
		if _, err := RunPreflight(context.Background(), PreflightOptions{
			Config: cfg, Credentials: bad, Client: client, SourceActor: "tenant_a",
		}); !HasCode(err, ErrCodePreflightAuthFailed) {
			t.Fatalf("expected %s for %q, got %v", ErrCodePreflightAuthFailed, tok, err)
		}
	}

	// Missing verify_url without Trace_B -> MISSING_VERIFY_URL unless waived.
	noVerifyCfg, err := config.ParseConfig([]byte(`
schema_version: 1
target: { base_url: ` + srv.URL + ` }
actors:
  tenant_a: { tenant: acme, auth: { env: { Authorization: { var: A } } } }
  tenant_b: { tenant: globex, auth: { env: { Authorization: { var: B } } } }
canaries: { tenant_a: ["canary-acme-99"] }
`))
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}
	if _, err := RunPreflight(context.Background(), PreflightOptions{
		Config: noVerifyCfg, Credentials: goodCreds, Client: client, SourceActor: "tenant_a", HasTraceB: false,
	}); !HasCode(err, ErrCodeMissingVerifyURL) {
		t.Fatalf("expected %s, got %v", ErrCodeMissingVerifyURL, err)
	}
	if _, err := RunPreflight(context.Background(), PreflightOptions{
		Config: noVerifyCfg, Credentials: goodCreds, Client: client, SourceActor: "tenant_a", HasTraceB: false, AllowUnverifiedAuth: true,
	}); err != nil {
		t.Fatalf("expected AllowUnverifiedAuth to waive MISSING_VERIFY_URL, got %v", err)
	}
}

func TestCircuitBreaker_RaceVerifyAndTrip(t *testing.T) {
	var sessionDead atomic.Bool
	cb := NewCircuitBreaker(3, func(_ context.Context, actorID string) error {
		if sessionDead.Load() {
			return os.ErrInvalid
		}
		return nil
	})

	// 3 x 401 while verifyFn says session alive (e.g. API returns 401 on cross-tenant deny) -> does NOT trip.
	for i := 0; i < 4; i++ {
		if err := cb.RecordOutcome(context.Background(), "tenant_b", http.StatusUnauthorized, "", "application/json", nil); err != nil {
			t.Fatalf("expected alive verifyFn to keep breaker open, got %v", err)
		}
	}
	// Non-auth outcome resets consecutive counter cleanly.
	if err := cb.RecordOutcome(context.Background(), "tenant_b", http.StatusForbidden, "", "application/json", nil); err != nil {
		t.Fatalf("unexpected error on 403: %v", err)
	}

	// Concurrent load after session dies mid-run -> trips cleanly under -race with AUTH_BROKEN.
	sessionDead.Store(true)
	var wg sync.WaitGroup
	var brokenCount atomic.Int32
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 5; i++ {
				if err := cb.RecordOutcome(context.Background(), "tenant_b", http.StatusUnauthorized, "", "application/json", nil); HasCode(err, ErrCodeAuthBroken) {
					brokenCount.Add(1)
				}
			}
		}()
	}
	wg.Wait()

	actor, _, tripped := cb.Tripped()
	if !tripped || actor != "tenant_b" || brokenCount.Load() == 0 {
		t.Fatalf("expected breaker tripped for tenant_b, tripped=%v actor=%q count=%d", tripped, actor, brokenCount.Load())
	}
	// Anonymous probes never trip the breaker even if already healthy before; once tripped, Err() stays AUTH_BROKEN.
	if !HasCode(cb.Err(), ErrCodeAuthBroken) {
		t.Fatalf("expected Err() == AUTH_BROKEN, got %v", cb.Err())
	}
}

func TestRunPreflight_ExtractsIdentityIDs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Header.Get("Authorization") {
		case "Bearer tok-a":
			_, _ = io.WriteString(w, `{"data":{"id":"11111111-1111-4111-8111-111111111111","email":"a@acme.test"}}`)
		case "Bearer tok-b":
			_, _ = io.WriteString(w, `{"id":202,"email":"b@globex.test"}`)
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer srv.Close()

	yamlCfg := `
schema_version: 1
target: { base_url: "` + srv.URL + `" }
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
  tenant_a: ["canary-acme-99"]
`
	cfg, err := config.ParseConfig([]byte(yamlCfg))
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}
	creds := map[string]*Credentials{
		"tenant_a": {ActorID: "tenant_a", Headers: map[string]string{"Authorization": "Bearer tok-a"}},
		"tenant_b": {ActorID: "tenant_b", Headers: map[string]string{"Authorization": "Bearer tok-b"}},
	}
	rep, err := RunPreflight(context.Background(), PreflightOptions{
		Config:      cfg,
		Credentials: creds,
		SourceActor: "tenant_a",
		HasTraceB:   true,
	})
	if err != nil {
		t.Fatalf("RunPreflight failed: %v", err)
	}
	if rep.IdentityIDs["tenant_a"] != "11111111-1111-4111-8111-111111111111" {
		t.Fatalf("expected UUID data.id for tenant_a, got %q", rep.IdentityIDs["tenant_a"])
	}
	if rep.IdentityIDs["tenant_b"] != "202" {
		t.Fatalf("expected numeric id 202 for tenant_b, got %q", rep.IdentityIDs["tenant_b"])
	}
}

func mustQuote(t *testing.T, s string) string {
	t.Helper()
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(b.String())
}

func intToStr(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
