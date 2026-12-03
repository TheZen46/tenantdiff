// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheZen46/tenantdiff/internal/config"
)

func TestHelperRefreshProcess(t *testing.T) {
	if os.Getenv("GO_WANT_REFRESH_HELPER") != "1" {
		return
	}
	counterFile := os.Getenv("REFRESH_COUNT_FILE")
	n := 1
	if counterFile != "" {
		raw, _ := os.ReadFile(counterFile)
		n = len(raw) + 1
		_ = os.WriteFile(counterFile, append(raw, 'x'), 0o600)
	}
	mode := os.Getenv("REFRESH_TEST_MODE")
	if mode == "fail" {
		os.Exit(5)
	}
	time.Sleep(40 * time.Millisecond)
	_ = json.NewEncoder(os.Stdout).Encode(acquireOutput{
		SchemaVersion: "1.0",
		Headers:       map[string]string{"Authorization": "Bearer refreshed-tok-" + intToStr(n)},
	})
	os.Exit(0)
}

func TestSessionManager_SingleFlightRefreshWith32Goroutines(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	countFile := filepath.Join(dir, "count.txt")
	cfg, err := config.ParseConfig([]byte(`
schema_version: 1
target:
  base_url: http://127.0.0.1:8080
actors:
  tenant_a:
    tenant: acme
    verify_url: /me
    auth:
      env: { Authorization: { var: TOK_A, prefix: "Bearer " } }
      refresh: [` + mustQuote(t, exe) + `, "-test.run=^TestHelperRefreshProcess$"]
      max_refreshes: 2
  tenant_b:
    tenant: globex
    verify_url: /me
    auth:
      env: { Authorization: { var: TOK_B, prefix: "Bearer " } }
`))
	if err != nil {
		t.Fatal(err)
	}
	env := append(os.Environ(), "GO_WANT_REFRESH_HELPER=1", "REFRESH_COUNT_FILE="+countFile)
	sm := NewSessionManager(cfg, map[string]*Credentials{
		"tenant_a": {ActorID: "tenant_a", Headers: map[string]string{"Authorization": "Bearer expired"}},
		"tenant_b": {ActorID: "tenant_b", Headers: map[string]string{"Authorization": "Bearer tok-b"}},
	}, "", env)

	const workers = 32
	var startWG, doneWG sync.WaitGroup
	startWG.Add(1)
	doneWG.Add(workers)
	var okCnt atomic.Int32
	for i := 0; i < workers; i++ {
		go func() {
			defer doneWG.Done()
			startWG.Wait()
			ep, refreshed, rErr := sm.RefreshIfNeeded(context.Background(), "tenant_a", 0)
			if rErr == nil && refreshed && ep == 1 {
				okCnt.Add(1)
			}
		}()
	}
	startWG.Done()
	doneWG.Wait()

	if okCnt.Load() != workers {
		t.Fatalf("expected all %d workers to receive epoch 1, got %d", workers, okCnt.Load())
	}
	rawCnt, _ := os.ReadFile(countFile)
	if len(rawCnt) != 1 {
		t.Fatalf("expected single-flight refresh to execute exactly once, ran %d times", len(rawCnt))
	}

	req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:8080/items", nil)
	ep := sm.Apply("tenant_a", req)
	if ep != 1 || req.Header.Get("Authorization") != "Bearer refreshed-tok-1" {
		t.Fatalf("expected refreshed token at epoch 1, got ep=%d header=%q", ep, req.Header.Get("Authorization"))
	}

	// Exhaust max_refreshes=2 -> second succeeds, third returns AUTH_BROKEN.
	if ep2, ok2, err2 := sm.RefreshIfNeeded(context.Background(), "tenant_a", 1); err2 != nil || !ok2 || ep2 != 2 {
		t.Fatalf("expected 2nd refresh to succeed, got ep=%d ok=%v err=%v", ep2, ok2, err2)
	}
	if _, ok3, err3 := sm.RefreshIfNeeded(context.Background(), "tenant_a", 2); ok3 || !HasCode(err3, ErrCodeAuthBroken) {
		t.Fatalf("expected 3rd refresh to return AUTH_BROKEN, got ok=%v err=%v", ok3, err3)
	}
}

func TestSessionManager_CookieJarAndCSRFCrossActorIsolation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/csrf" {
			http.SetCookie(w, &http.Cookie{Name: "csrftoken", Value: "boot-csrf-a", Path: "/"})
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "boot-sid-a", Path: "/"})
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg, err := config.ParseConfig([]byte(`
schema_version: 1
target: { base_url: ` + srv.URL + ` }
actors:
  tenant_a:
    tenant: acme
    auth:
      env: { Cookie: { var: C_A } }
      session_mode: cookie_jar
      csrf:
        cookie_name: csrftoken
        header_name: X-CSRF-Token
        bootstrap_url: /csrf
  tenant_b:
    tenant: globex
    auth:
      env: { Cookie: { var: C_B } }
      session_mode: cookie_jar
      csrf:
        cookie_name: csrftoken
        header_name: X-CSRF-Token
`))
	if err != nil {
		t.Fatal(err)
	}
	sm := NewSessionManager(cfg, map[string]*Credentials{
		"tenant_a": {ActorID: "tenant_a", Headers: map[string]string{"Cookie": "sid=init-a"}},
		"tenant_b": {ActorID: "tenant_b", Headers: map[string]string{"Cookie": "sid=init-b; csrftoken=csrf-b"}},
	}, "", nil)

	if err := sm.Bootstrap(context.Background(), NewStaticHTTPClient(5*time.Second, false), ""); err != nil {
		t.Fatalf("Bootstrap failed: %v", err)
	}

	reqA, _ := http.NewRequest(http.MethodPatch, srv.URL+"/items/1", nil)
	sm.Apply("tenant_a", reqA)
	if reqA.Header.Get("X-CSRF-Token") != "boot-csrf-a" || reqA.Header.Get("Cookie") != "csrftoken=boot-csrf-a; sid=boot-sid-a" {
		t.Fatalf("unexpected tenant_a cookie/CSRF headers: cookie=%q csrf=%q", reqA.Header.Get("Cookie"), reqA.Header.Get("X-CSRF-Token"))
	}

	// Verify tenant_b remains 100% isolated from tenant_a's Set-Cookie/CSRF.
	reqB, _ := http.NewRequest(http.MethodPatch, srv.URL+"/items/2", nil)
	sm.Apply("tenant_b", reqB)
	if reqB.Header.Get("X-CSRF-Token") != "csrf-b" || reqB.Header.Get("Cookie") != "csrftoken=csrf-b; sid=init-b" {
		t.Fatalf("cross-actor cookie leak on tenant_b: cookie=%q csrf=%q", reqB.Header.Get("Cookie"), reqB.Header.Get("X-CSRF-Token"))
	}

	// Simulate rotated Set-Cookie for tenant_b.
	sm.ObserveResponse("tenant_b", &http.Response{
		Header: http.Header{"Set-Cookie": []string{"csrftoken=csrf-b-2; Path=/", "sid=rot-sid-b; Path=/"}},
	})
	reqB2, _ := http.NewRequest(http.MethodPatch, srv.URL+"/items/2", nil)
	sm.Apply("tenant_b", reqB2)
	if reqB2.Header.Get("X-CSRF-Token") != "csrf-b-2" || reqB2.Header.Get("Cookie") != "csrftoken=csrf-b-2; sid=rot-sid-b" {
		t.Fatalf("expected rotated CSRF/cookie for tenant_b, got cookie=%q csrf=%q", reqB2.Header.Get("Cookie"), reqB2.Header.Get("X-CSRF-Token"))
	}
}
