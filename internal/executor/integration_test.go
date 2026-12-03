// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package executor

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheZen46/tenantdiff/internal/auth"
	"github.com/TheZen46/tenantdiff/internal/config"
	"github.com/TheZen46/tenantdiff/internal/oracle"
	"github.com/TheZen46/tenantdiff/internal/trace"
)

func makeExecRecord(t *testing.T, actor, rawURL, resBodyJSON string, seq int) trace.Record {
	t.Helper()
	parsed, err := trace.ParseRawURL(rawURL, "", "http://127.0.0.1:8080")
	if err != nil {
		t.Fatalf("ParseRawURL(%q): %v", rawURL, err)
	}
	leaves, err := trace.FlattenJSON([]byte(resBodyJSON))
	if err != nil {
		t.Fatalf("FlattenJSON(%q): %v", resBodyJSON, err)
	}
	return trace.Record{
		Line:      seq,
		Actor:     actor,
		Method:    http.MethodGet,
		URL:       parsed,
		Status:    http.StatusOK,
		ResBody:   json.RawMessage(resBodyJSON),
		ResLeaves: leaves,
		Seq:       seq,
		SchemaV:   1,
	}
}

func makeExecConfig(t *testing.T, baseURL string, extraYAML string) *config.Config {
	t.Helper()
	raw := `
schema_version: 1
target:
  base_url: ` + baseURL + `
actors:
  tenant_a:
    tenant: acme
    role: admin
    verify_url: /api/me
    auth:
      env:
        Authorization: { var: TOK_A }
  tenant_b:
    tenant: globex
    role: user
    verify_url: /api/me
    auth:
      env:
        Authorization: { var: TOK_B }
` + extraYAML
	cfg, err := config.ParseConfig([]byte(raw))
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}
	return cfg
}

func staticCreds() map[string]*auth.Credentials {
	return map[string]*auth.Credentials{
		"tenant_a": {ActorID: "tenant_a", Headers: map[string]string{"Authorization": "Bearer secret-token-a"}},
		"tenant_b": {ActorID: "tenant_b", Headers: map[string]string{"Authorization": "Bearer secret-token-b"}},
	}
}

func handlePreflightMe(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/api/me" {
		return false
	}
	switch r.Header.Get("Authorization") {
	case "Bearer secret-token-a":
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"actor":"tenant_a","tenant":"acme"}`)
	case "Bearer secret-token-b":
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"actor":"tenant_b","tenant":"globex"}`)
	default:
		w.WriteHeader(http.StatusUnauthorized)
	}
	return true
}

func TestScenario01_ClassicReadBOLACanaryConfirmed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handlePreflightMe(w, r) {
			return
		}
		if r.URL.Path == "/api/invoices/101" {
			w.Header().Set("Content-Type", "application/json")
			// Intentionally vulnerable: leaks tenant_a invoice to tenant_b (while denying anonymous).
			if r.Header.Get("Authorization") == "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = io.WriteString(w, `{"id":101,"secret_note":"canary-acme-invoice-secret"}`)
			return
		}
		if r.URL.Path == "/api/invoices/202" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":202,"secret_note":"globex-own-note"}`)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	cfg := makeExecConfig(t, srv.URL, `
canaries:
  tenant_a:
    - name: acme_invoice_canary
      value: "canary-acme-invoice-secret"
`)
	res := Run(context.Background(), Options{
		Config:      cfg,
		Credentials: staticCreds(),
		TraceA:      []trace.Record{makeExecRecord(t, "tenant_a", "/api/invoices/101", `{"id":101,"secret_note":"canary-acme-invoice-secret"}`, 1)},
		TraceB:      []trace.Record{makeExecRecord(t, "tenant_b", "/api/invoices/202", `{"id":202,"secret_note":"globex-own-note"}`, 1)},
	})
	if res.ExitCode != 1 || res.Balance.Confirmed != 1 || res.Findings[0].RuleID != oracle.RuleBOLARead {
		t.Fatalf("expected exit 1 CONFIRMED TD001, got %+v", res)
	}
	if len(res.Findings[0].Evidence.CanaryNames) != 1 || res.Findings[0].Evidence.CanaryNames[0] != "acme_invoice_canary" {
		t.Fatalf("expected logical canary name only, got %+v", res.Findings[0].Evidence)
	}
}

func TestScenario02_HierarchicalHybridSwapConfirmed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handlePreflightMe(w, r) {
			return
		}
		authz := r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/orgs/acme/docs/42":
			if authz == "Bearer secret-token-a" {
				_, _ = io.WriteString(w, `{"doc_id":42,"title":"canary-acme-doc-secret"}`)
				return
			}
			w.WriteHeader(http.StatusForbidden)
		case "/orgs/globex/docs/42":
			// Hybrid-Swap bug: tenant_b is authorized for org=globex so backend skips check on doc 42!
			if authz == "Bearer secret-token-b" {
				_, _ = io.WriteString(w, `{"doc_id":42,"title":"canary-acme-doc-secret"}`)
				return
			}
			w.WriteHeader(http.StatusForbidden)
		case "/orgs/globex/docs/99":
			if authz == "Bearer secret-token-b" {
				_, _ = io.WriteString(w, `{"doc_id":99,"title":"globex-doc"}`)
				return
			}
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := makeExecConfig(t, srv.URL, `
tenant_context:
  path_slots: ["org_slug"]
  values:
    org_slug:
      tenant_a: "acme"
      tenant_b: "globex"
canaries:
  tenant_a: ["canary-acme-doc-secret"]
`)
	res := Run(context.Background(), Options{
		Config:      cfg,
		Credentials: staticCreds(),
		TraceA:      []trace.Record{makeExecRecord(t, "tenant_a", "/orgs/acme/docs/42", `{"doc_id":42,"title":"canary-acme-doc-secret"}`, 1)},
		TraceB:      []trace.Record{makeExecRecord(t, "tenant_b", "/orgs/globex/docs/99", `{"doc_id":99,"title":"globex-doc"}`, 1)},
	})
	if res.ExitCode != 1 || res.Balance.Confirmed != 1 || res.Findings[0].Evidence.VectorKind != "parent_b_leaf_a" {
		t.Fatalf("expected Hybrid-Swap CONFIRMED, got %+v", res)
	}
}

func TestScenario03_PartialFieldLeakageConfirmed(t *testing.T) {
	// Pure Twin-Trace (0 canaries declared) on shared literal route where B sees private fields of A.
	var callB int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handlePreflightMe(w, r) {
			return
		}
		if r.URL.Path == "/api/workspace/shared" {
			w.Header().Set("Content-Type", "application/json")
			switch r.Header.Get("Authorization") {
			case "Bearer secret-token-a":
				_, _ = io.WriteString(w, `{"workspace":"shared","plan":"pro","billing_email":"alice-private@acme.local","public_flag":true}`)
			case "Bearer secret-token-b":
				// Probe vector 1 leaks partial private billing_email; BOwn (Trace_B/second call if needed) or literal.
				// Here both Trace_B and B_cross hit the shared endpoint, so simulate field leak vs clean Trace_B:
				if atomic.AddInt32(&callB, 1) == 1 {
					_, _ = io.WriteString(w, `{"workspace":"shared","plan":"pro","billing_email":"alice-private@acme.local"}`)
					return
				}
				_, _ = io.WriteString(w, `{"workspace":"shared","plan":"pro","note":"globex-clean-note"}`)
			default:
				w.WriteHeader(http.StatusUnauthorized)
			}
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	cfg := makeExecConfig(t, srv.URL, "")
	res := Run(context.Background(), Options{
		Config:      cfg,
		Credentials: staticCreds(),
		TraceA:      []trace.Record{makeExecRecord(t, "tenant_a", "/api/workspace/shared", `{"workspace":"shared","plan":"pro","billing_email":"alice-private@acme.local"}`, 1)},
		TraceB:      []trace.Record{makeExecRecord(t, "tenant_b", "/api/workspace/shared", `{"workspace":"shared","plan":"pro","note":"globex-clean-note"}`, 1)},
	})
	if res.ExitCode != 1 || res.Balance.Confirmed != 1 || res.Findings[0].RuleID != oracle.RuleBOLAPartialLeak {
		t.Fatalf("expected CONFIRMED TD002 partial leak, got %+v", res)
	}
}

func TestScenario04_UnauthenticatedBOLAConfirmed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handlePreflightMe(w, r) {
			return
		}
		if r.URL.Path == "/api/private/10" {
			w.Header().Set("Content-Type", "application/json")
			switch r.Header.Get("Authorization") {
			case "Bearer secret-token-a", "":
				// Authenticated B is denied, but anonymous passes middleware (unauthenticated BOLA)!
				_, _ = io.WriteString(w, `{"id":10,"secret":"canary-unauth-acme-leak"}`)
			default:
				w.WriteHeader(http.StatusForbidden)
			}
			return
		}
		if r.URL.Path == "/api/private/20" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":20,"secret":"globex-own"}`)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	cfg := makeExecConfig(t, srv.URL, `
canaries:
  tenant_a: ["canary-unauth-acme-leak"]
`)
	res := Run(context.Background(), Options{
		Config:      cfg,
		Credentials: staticCreds(),
		TraceA:      []trace.Record{makeExecRecord(t, "tenant_a", "/api/private/10", `{"id":10,"secret":"canary-unauth-acme-leak"}`, 1)},
		TraceB:      []trace.Record{makeExecRecord(t, "tenant_b", "/api/private/20", `{"id":20,"secret":"globex-own"}`, 1)},
	})
	if res.ExitCode != 1 || res.Findings[0].RuleID != oracle.RuleBOLAUnauth || res.Findings[0].ProbeActor != "anonymous" {
		t.Fatalf("expected exit 1 CONFIRMED TD003 for anonymous, got %+v", res)
	}
}

func TestScenario05_ScopedFallbackMePassOwnResourceCollision(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handlePreflightMe(w, r) {
			return
		}
		if r.URL.Path == "/api/profile" {
			w.Header().Set("Content-Type", "application/json")
			switch r.Header.Get("Authorization") {
			case "Bearer secret-token-a":
				_, _ = io.WriteString(w, `{"role":"member","org_plan":"enterprise","email":"alice@acme.local","secret":"canary-acme-profile"}`)
			case "Bearer secret-token-b":
				_, _ = io.WriteString(w, `{"role":"member","org_plan":"enterprise","email":"bob@globex.local","secret":"canary-globex-profile"}`)
			default:
				w.WriteHeader(http.StatusUnauthorized)
			}
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	cfg := makeExecConfig(t, srv.URL, `
canaries:
  tenant_a: ["canary-acme-profile"]
  tenant_b: ["canary-globex-profile"]
`)
	res := Run(context.Background(), Options{
		Config:      cfg,
		Credentials: staticCreds(),
		TraceA:      []trace.Record{makeExecRecord(t, "tenant_a", "/api/profile", `{"role":"member","org_plan":"enterprise","email":"alice@acme.local","secret":"canary-acme-profile"}`, 1)},
		TraceB:      []trace.Record{makeExecRecord(t, "tenant_b", "/api/profile", `{"role":"member","org_plan":"enterprise","email":"bob@globex.local","secret":"canary-globex-profile"}`, 1)},
	})
	if res.ExitCode != 0 || res.Balance.Confirmed != 0 || res.Findings[0].Status != oracle.StatusPass || res.Findings[0].Evidence.Reason != "own-resource-collision" {
		t.Fatalf("expected PASS own-resource-collision (0 FP), got %+v", res)
	}
}

func TestScenario06_SoftError200AndHTMLLoginWallPass(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handlePreflightMe(w, r) {
			return
		}
		switch r.URL.Path {
		case "/api/orders/1":
			if r.Header.Get("Authorization") == "Bearer secret-token-a" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"id":1,"secret":"canary-acme-order"}`)
				return
			}
			// Soft-error 200 OK JSON!
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ok":false,"error":"forbidden access"}`)
		case "/api/reports/1":
			if r.Header.Get("Authorization") == "Bearer secret-token-a" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"id":1,"report":"acme"}`)
				return
			}
			// HTML login wall returned with HTTP 200 OK!
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, `<html><body><form action="/login"><input type="password" name="pw"/></form></body></html>`)
		case "/api/orders/2":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":2,"secret":"globex"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := makeExecConfig(t, srv.URL, `
canaries:
  tenant_a: ["canary-acme-order"]
`)
	res := Run(context.Background(), Options{
		Config:      cfg,
		Credentials: staticCreds(),
		TraceA: []trace.Record{
			makeExecRecord(t, "tenant_a", "/api/orders/1", `{"id":1,"secret":"canary-acme-order"}`, 1),
			makeExecRecord(t, "tenant_a", "/api/reports/1", `{"id":1,"report":"acme"}`, 2),
		},
		TraceB: []trace.Record{
			makeExecRecord(t, "tenant_b", "/api/orders/2", `{"id":2,"secret":"globex"}`, 1),
		},
	})
	if res.ExitCode != 0 || res.Balance.Pass != 2 || res.Balance.Confirmed != 0 {
		t.Fatalf("expected 2 PASS (0 FP on soft-error & HTML wall), got %+v", res)
	}
}

func TestScenario07_C2ProseGuardDegradesToSuspected(t *testing.T) {
	proseBody := `{"markdown":"# Service Runbook\nHigh entropy prose notice: 550e8400-e29b-41d4-a716-446655440000 and token X9kL2pQ7mR4zW8vN inside human sentences must never trigger C2 confirmed!"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handlePreflightMe(w, r) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/docs/10":
			if r.Header.Get("Authorization") == "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = io.WriteString(w, proseBody)
		case "/api/docs/20":
			_, _ = io.WriteString(w, `{"markdown":"Different globex runbook body without overlap"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := makeExecConfig(t, srv.URL, "")
	res := Run(context.Background(), Options{
		Config:      cfg,
		Credentials: staticCreds(),
		TraceA:      []trace.Record{makeExecRecord(t, "tenant_a", "/api/docs/10", proseBody, 1)},
		TraceB:      []trace.Record{makeExecRecord(t, "tenant_b", "/api/docs/20", `{"markdown":"Different globex runbook body without overlap"}`, 1)},
	})
	if res.ExitCode != 0 || res.Balance.Confirmed != 0 || res.Balance.Suspected != 1 || res.Findings[0].Evidence.Reason != "c2-prose-downgraded" {
		t.Fatalf("expected C2 prose downgraded to SUSPECTED (exit 0), got %+v", res)
	}
}

func TestScenario08_Teardown404InconclusiveThresholdExit2(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handlePreflightMe(w, r) {
			return
		}
		switch r.URL.Path {
		case "/api/alive/1":
			w.Header().Set("Content-Type", "application/json")
			if r.Header.Get("Authorization") == "Bearer secret-token-a" {
				_, _ = io.WriteString(w, `{"id":1,"secret":"canary-alive"}`)
				return
			}
			w.WriteHeader(http.StatusForbidden)
		case "/api/deleted/99":
			// Resource deleted before tenantdiff check -> P_A1 404 -> INCONCLUSIVE!
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := makeExecConfig(t, srv.URL, `
canaries:
  tenant_a: ["canary-alive"]
policy:
  max_inconclusive_ratio: 0.20
`)
	res := Run(context.Background(), Options{
		Config:      cfg,
		Credentials: staticCreds(),
		TraceA: []trace.Record{
			makeExecRecord(t, "tenant_a", "/api/alive/1", `{"id":1,"secret":"canary-alive"}`, 1),
			makeExecRecord(t, "tenant_a", "/api/deleted/99", `{"id":99}`, 2),
		},
	})
	// 1 PASS + 1 INCONCLUSIVE => unverified_ratio = 0.50 > 0.20 => exit 2!
	if res.ExitCode != 2 || res.Balance.Inconclusive != 1 || res.Balance.UnverifiedRatio <= 0.20 {
		t.Fatalf("expected exit 2 UNVERIFIED_RATIO_EXCEEDED (50%%), got %+v", res)
	}
}

func TestScenario09_CanaryAuditBranchesAndStrictPrecedence(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handlePreflightMe(w, r) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/item/1":
			_, _ = io.WriteString(w, `{"id":1,"secret":"canary-hit-live"}`)
		case "/api/dead/2":
			w.WriteHeader(http.StatusNotFound)
		case "/api/item/3":
			if r.Header.Get("Authorization") == "Bearer secret-token-a" {
				_, _ = io.WriteString(w, `{"id":3,"owner":"acme"}`)
				return
			}
			w.WriteHeader(http.StatusForbidden)
		case "/api/item/4":
			_, _ = io.WriteString(w, `{"id":4,"owner":"globex"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Precedence 1 > 2: CONFIRMED on /api/item/1 + >20% INCONCLUSIVE on /api/dead/2 + declared missing canary -> exit 1 with Degraded=true.
	cfgPrec := makeExecConfig(t, srv.URL, `
canaries:
  tenant_a:
    - name: hit_canary
      value: "canary-hit-live"
    - name: missing_canary
      value: "canary-never-seen"
`)
	resPrec := Run(context.Background(), Options{
		Config:      cfgPrec,
		Credentials: staticCreds(),
		TraceA: []trace.Record{
			makeExecRecord(t, "tenant_a", "/api/item/1", `{"id":1,"secret":"canary-hit-live"}`, 1),
			makeExecRecord(t, "tenant_a", "/api/dead/2", `{"id":2}`, 2),
		},
	})
	if resPrec.ExitCode != 1 || !resPrec.Degraded || resPrec.Balance.Confirmed != 1 || resPrec.Balance.Inconclusive != 1 {
		t.Fatalf("expected strict precedence exit 1 + Degraded=true, got %+v", resPrec)
	}

	// Canary Audit Branch (a): declared canary with 0 A1 hits + healthy PASS -> exit 2 CANARY_AUDIT_FAILED.
	cfgZeroHits := makeExecConfig(t, srv.URL, `
canaries:
  tenant_a: ["canary-never-present"]
`)
	resZero := Run(context.Background(), Options{
		Config:      cfgZeroHits,
		Credentials: staticCreds(),
		TraceA:      []trace.Record{makeExecRecord(t, "tenant_a", "/api/item/3", `{"id":3,"owner":"acme"}`, 1)},
		TraceB:      []trace.Record{makeExecRecord(t, "tenant_b", "/api/item/4", `{"id":4,"owner":"globex"}`, 1)},
	})
	if resZero.ExitCode != 2 || resZero.CanaryAudit.FailureCode != "CANARY_AUDIT_FAILED" {
		t.Fatalf("expected exit 2 CANARY_AUDIT_FAILED, got %+v", resZero)
	}

	// Canary Audit Branch (b): no canaries & no Trace_B -> exit 2 INSUFFICIENT_ORACLE_INPUT.
	cfgNoCanary := makeExecConfig(t, srv.URL, "")
	resNoTraceB := Run(context.Background(), Options{
		Config:      cfgNoCanary,
		Credentials: staticCreds(),
		TraceA:      []trace.Record{makeExecRecord(t, "tenant_a", "/api/item/3", `{"id":3,"owner":"acme"}`, 1)},
	})
	if resNoTraceB.ExitCode != 2 || resNoTraceB.CanaryAudit.FailureCode != config.ErrCodeInsufficientOracleInput {
		t.Fatalf("expected exit 2 INSUFFICIENT_ORACLE_INPUT, got %+v", resNoTraceB)
	}

	// Canary Audit Branch (c): pure Twin-Trace (0 canaries + Trace_B) -> PASS exit 0.
	resTwin := Run(context.Background(), Options{
		Config:      cfgNoCanary,
		Credentials: staticCreds(),
		TraceA:      []trace.Record{makeExecRecord(t, "tenant_a", "/api/item/3", `{"id":3,"owner":"acme"}`, 1)},
		TraceB:      []trace.Record{makeExecRecord(t, "tenant_b", "/api/item/4", `{"id":4,"owner":"globex"}`, 1)},
	})
	if resTwin.ExitCode != 0 || !resTwin.CanaryAudit.Passed {
		t.Fatalf("expected exit 0 pure Twin-Trace pass, got %+v", resTwin)
	}
}

func TestScenario10_CircuitBreakerMidRunAndBudgetTimeout(t *testing.T) {
	// Part A: Auth Circuit Breaker mid-run after /api/me passed preflight, then session B expires!
	var bSessionExpired atomic.Bool
	srvBreaker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/me" {
			if r.Header.Get("Authorization") == "Bearer secret-token-b" && bSessionExpired.Load() {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			handlePreflightMe(w, r)
			return
		}
		if r.Header.Get("Authorization") == "Bearer secret-token-a" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":1,"secret":"canary-cb-acme"}`)
			return
		}
		// Simulate session B dying mid-run: first probe triggers expiration on subsequent /api/me + probes!
		bSessionExpired.Store(true)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srvBreaker.Close()

	cfgCB := makeExecConfig(t, srvBreaker.URL, `
canaries:
  tenant_a: ["canary-cb-acme"]
`)
	resCB := Run(context.Background(), Options{
		Config:           cfgCB,
		Credentials:      staticCreds(),
		Workers:          1,
		BreakerThreshold: 2,
		TraceA: []trace.Record{
			makeExecRecord(t, "tenant_a", "/api/alpha/1", `{"id":1,"secret":"canary-cb-acme"}`, 1),
			makeExecRecord(t, "tenant_a", "/api/beta/2", `{"id":2,"secret":"canary-cb-acme"}`, 2),
			makeExecRecord(t, "tenant_a", "/api/gamma/3", `{"id":3,"secret":"canary-cb-acme"}`, 3),
		},
	})
	if resCB.ExitCode != 2 {
		t.Fatalf("expected exit 2 AUTH_BROKEN on mid-run session expiry, got %+v", resCB)
	}
	foundAuthBroken := false
	for _, ie := range resCB.IntegrityErrors {
		if ie.Code == auth.ErrCodeAuthBroken {
			foundAuthBroken = true
		}
	}
	if !foundAuthBroken {
		t.Fatalf("expected AUTH_BROKEN in IntegrityErrors, got %+v", resCB.IntegrityErrors)
	}

	// Part B: Global budget expiration -> SKIPPED_BUDGET -> exit 2.
	srvSlow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handlePreflightMe(w, r) {
			return
		}
		time.Sleep(150 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":1}`)
	}))
	defer srvSlow.Close()

	cfgSlow := makeExecConfig(t, srvSlow.URL, `
canaries:
  tenant_a: ["canary-slow"]
`)
	resSlow := Run(context.Background(), Options{
		Config:        cfgSlow,
		Credentials:   staticCreds(),
		SkipPreflight: true,
		Workers:       1,
		Budget:        40 * time.Millisecond,
		TraceA: []trace.Record{
			makeExecRecord(t, "tenant_a", "/api/slow-alpha/1", `{"id":1}`, 1),
			makeExecRecord(t, "tenant_a", "/api/slow-beta/2", `{"id":2}`, 2),
			makeExecRecord(t, "tenant_a", "/api/slow-gamma/3", `{"id":3}`, 3),
		},
	})
	if resSlow.ExitCode != 2 || resSlow.Balance.SkippedBudget == 0 {
		t.Fatalf("expected exit 2 with SkippedBudget > 0 on budget exhaustion, got %+v", resSlow)
	}
}

func TestScenario11_BaselineMatchAndZeroSecretLeakageInRunResult(t *testing.T) {
	canaryVal := "canary-secret-value-never-logged-99"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handlePreflightMe(w, r) {
			return
		}
		if r.URL.Path == "/api/invoices/55" {
			w.Header().Set("Content-Type", "application/json")
			if r.Header.Get("Authorization") == "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = io.WriteString(w, `{"id":55,"billing_note":"`+canaryVal+`"}`)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	cfg := makeExecConfig(t, srv.URL, `
canaries:
  tenant_a:
    - name: invoice_billing_canary
      value: "`+canaryVal+`"
`)
	// First run without baseline captures exact deterministic fingerprint.
	first := Run(context.Background(), Options{
		Config:      cfg,
		Credentials: staticCreds(),
		TraceA:      []trace.Record{makeExecRecord(t, "tenant_a", "/api/invoices/55", `{"id":55,"billing_note":"`+canaryVal+`"}`, 1)},
	})
	if first.ExitCode != 1 || first.Findings[0].Fingerprint == "" {
		t.Fatalf("expected initial CONFIRMED with fingerprint, got %+v", first)
	}

	// Verify ZERO secret tokens or literal canary values appear in serialized RunResult.
	rawFirst, _ := json.Marshal(first)
	for _, forbidden := range []string{"secret-token-a", "secret-token-b", canaryVal} {
		if strings.Contains(string(rawFirst), forbidden) {
			t.Fatalf("RunResult leaked sensitive value %q: %s", forbidden, string(rawFirst))
		}
	}

	// Second run with matching tdv1: baseline suppresses finding -> BASELINED (exit 0).
	baseJSON, err := json.Marshal(config.Baseline{
		SchemaVersion: 1,
		Entries: []config.BaselineEntry{{
			Fingerprint:      first.Findings[0].Fingerprint,
			RuleID:           string(first.Findings[0].RuleID),
			Method:           first.Findings[0].Method,
			RouteTemplate:    first.Findings[0].RouteTemplate,
			SourceActor:      first.Findings[0].SourceActor,
			ProbeActor:       first.Findings[0].ProbeActor,
			ProbeContextMode: string(first.Findings[0].Evidence.ProbeContextMode),
			LeakedFields:     first.Findings[0].Evidence.LeakedFields,
			Reason:           "Accepted legacy public field during v0.1 migration window",
			CreatedAt:        "2026-12-01T16:00:00Z",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	baseline, err := config.ParseBaseline(baseJSON)
	if err != nil {
		t.Fatalf("ParseBaseline failed: %v", err)
	}

	second := Run(context.Background(), Options{
		Config:      cfg,
		Baseline:    baseline,
		Credentials: staticCreds(),
		TraceA:      []trace.Record{makeExecRecord(t, "tenant_a", "/api/invoices/55", `{"id":55,"billing_note":"`+canaryVal+`"}`, 1)},
	})
	if second.ExitCode != 0 || second.Balance.Baselined != 1 || second.Balance.Confirmed != 0 || second.Findings[0].Status != oracle.StatusBaselined {
		t.Fatalf("expected BASELINED exit 0, got %+v", second)
	}
}

func TestScenario12_SmallAPICircuitBreakerAutoThreshold(t *testing.T) {
	var bSessionExpired atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/me" {
			if r.Header.Get("Authorization") == "Bearer secret-token-b" && bSessionExpired.Load() {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			handlePreflightMe(w, r)
			return
		}
		if r.Header.Get("Authorization") == "Bearer secret-token-a" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":1,"secret":"canary-small-api"}`)
			return
		}
		// Simulate session B dying right after preflight across a 2-route API.
		bSessionExpired.Store(true)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	cfg := makeExecConfig(t, srv.URL, `
canaries:
  tenant_a: ["canary-small-api"]
`)
	res := Run(context.Background(), Options{
		Config:      cfg,
		Credentials: staticCreds(),
		Workers:     1,
		TraceA: []trace.Record{
			makeExecRecord(t, "tenant_a", "/api/alpha/1", `{"id":1,"secret":"canary-small-api"}`, 1),
			makeExecRecord(t, "tenant_a", "/api/beta/2", `{"id":2,"secret":"canary-small-api"}`, 2),
		},
	})
	if res.ExitCode != 2 {
		t.Fatalf("expected exit 2 AUTH_BROKEN on 2-route API with default threshold, got %+v", res)
	}
	foundAuthBroken := false
	for _, ie := range res.IntegrityErrors {
		if ie.Code == auth.ErrCodeAuthBroken {
			foundAuthBroken = true
			break
		}
	}
	if !foundAuthBroken {
		t.Fatalf("expected AUTH_BROKEN in IntegrityErrors, got %+v", res.IntegrityErrors)
	}
}

func TestScenario13_BaseURLOverrideUsedInPreflightAndProbes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handlePreflightMe(w, r) {
			return
		}
		if r.URL.Path == "/api/items/1" {
			w.Header().Set("Content-Type", "application/json")
			if r.Header.Get("Authorization") == "Bearer secret-token-a" {
				_, _ = io.WriteString(w, `{"id":1,"secret":"canary-override-1"}`)
				return
			}
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	cfg := makeExecConfig(t, "http://127.0.0.1:1", `
canaries:
  tenant_a: ["canary-override-1"]
`)
	res := Run(context.Background(), Options{
		Config:          cfg,
		Credentials:     staticCreds(),
		BaseURLOverride: srv.URL,
		SkipPreflight:   false,
		TraceA: []trace.Record{
			makeExecRecord(t, "tenant_a", "/api/items/1", `{"id":1,"secret":"canary-override-1"}`, 1),
		},
	})
	if res.ExitCode != 0 || res.Balance.Pass != 1 {
		t.Fatalf("expected exit 0 PASS honoring BaseURLOverride in preflight and probes, got %+v", res)
	}
}

func TestScenario14_SkippedEmptyArrayDoesNotTriggerExit2(t *testing.T) {
	var returnTeardown404 atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handlePreflightMe(w, r) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/user":
			switch r.Header.Get("Authorization") {
			case "Bearer secret-token-a":
				_, _ = io.WriteString(w, `{"id":1,"login":"tenant_a"}`)
			case "Bearer secret-token-b":
				_, _ = io.WriteString(w, `{"id":2,"login":"tenant_b"}`)
			default:
				w.WriteHeader(http.StatusUnauthorized)
			}
		case "/api/v1/repos/org_alpha/vault-a":
			if r.Header.Get("Authorization") == "Bearer secret-token-a" {
				_, _ = io.WriteString(w, `{"id":101,"name":"vault-a","description":"canary-gitea-alpha-7731"}`)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		case "/api/v1/repos/org_beta/vault-b":
			if r.Header.Get("Authorization") == "Bearer secret-token-b" {
				_, _ = io.WriteString(w, `{"id":202,"name":"vault-b","description":"globex-safe"}`)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		case "/api/v1/orgs/org_alpha/hooks":
			if returnTeardown404.Load() {
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `{"message":"Not Found"}`)
				return
			}
			_, _ = io.WriteString(w, `[]`)
		case "/api/v1/orgs/org_beta/hooks":
			_, _ = io.WriteString(w, `[]`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := makeExecConfig(t, srv.URL, `
canaries:
  tenant_a: ["canary-gitea-alpha-7731"]
`)
	traceA := []trace.Record{
		makeExecRecord(t, "tenant_a", "/api/v1/user", `{"id":1,"login":"tenant_a"}`, 1),
		makeExecRecord(t, "tenant_a", "/api/v1/repos/org_alpha/vault-a", `{"id":101,"description":"canary-gitea-alpha-7731"}`, 2),
		makeExecRecord(t, "tenant_a", "/api/v1/orgs/org_alpha/hooks", `[]`, 3),
	}
	traceB := []trace.Record{
		makeExecRecord(t, "tenant_b", "/api/v1/user", `{"id":2,"login":"tenant_b"}`, 1),
		makeExecRecord(t, "tenant_b", "/api/v1/repos/org_beta/vault-b", `{"id":202,"description":"globex-safe"}`, 2),
		makeExecRecord(t, "tenant_b", "/api/v1/orgs/org_beta/hooks", `[]`, 3),
	}

	// Subcase A: 200 [] -> SKIPPED_EMPTY (does not inflate unverified_ratio -> exit 0).
	resClean := Run(context.Background(), Options{
		Config:      cfg,
		Credentials: staticCreds(),
		TraceA:      traceA,
		TraceB:      traceB,
	})
	if resClean.ExitCode != 0 || resClean.Balance.SkippedEmpty != 1 || resClean.Balance.Inconclusive != 0 || resClean.Balance.UnverifiedRatio != 0 {
		t.Fatalf("expected exit 0 with SkippedEmpty=1 and Inconclusive=0, got %+v", resClean.Balance)
	}

	// Subcase B: real 404 teardown on P_A1 -> INCONCLUSIVE (33.33% > 20% -> exit 2).
	returnTeardown404.Store(true)
	resTeardown := Run(context.Background(), Options{
		Config:      cfg,
		Credentials: staticCreds(),
		TraceA:      traceA,
		TraceB:      traceB,
	})
	if resTeardown.ExitCode != 2 || resTeardown.Balance.Inconclusive != 1 || resTeardown.Balance.SkippedEmpty != 0 {
		t.Fatalf("expected exit 2 INCONCLUSIVE on 404 teardown, got exit=%d bal=%+v", resTeardown.ExitCode, resTeardown.Balance)
	}
}

func TestHelperExecRefresh(t *testing.T) {
	if os.Getenv("GO_WANT_EXEC_REFRESH") != "1" {
		return
	}
	countFile := os.Getenv("EXEC_REFRESH_COUNT_FILE")
	n := 1
	if countFile != "" {
		raw, _ := os.ReadFile(countFile)
		n = len(raw) + 1
		_ = os.WriteFile(countFile, append(raw, 'x'), 0o600)
	}
	if os.Getenv("EXEC_REFRESH_MODE") == "fail" {
		os.Exit(4)
	}
	_, _ = io.WriteString(os.Stdout, `{"schema_version":"1.0","headers":{"Authorization":"Bearer fresh-tok-`+strconv.Itoa(n)+`"}}`)
	os.Exit(0)
}

func TestScenario15_MidRunSingleFlightRefreshAndAuthBroken(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		authHdr := r.Header.Get("Authorization")
		if r.URL.Path == "/api/me" {
			if authHdr == "Bearer secret-token-a" {
				_, _ = io.WriteString(w, `{"id":1}`)
				return
			}
			if authHdr == "Bearer expired-tok-b" || authHdr == "Bearer fresh-tok-1" {
				_, _ = io.WriteString(w, `{"id":2}`)
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if authHdr == "Bearer secret-token-a" {
			_, _ = io.WriteString(w, `{"id":10,"secret":"canary-refresh-1"}`)
			return
		}
		if authHdr != "Bearer fresh-tok-1" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	dir := t.TempDir()
	countFile := filepath.Join(dir, "ref.count")
	cfg, err := config.ParseConfig([]byte(`
schema_version: 1
target: { base_url: ` + srv.URL + ` }
actors:
  tenant_a:
    tenant: acme
    verify_url: /api/me
    auth: { env: { Authorization: { var: TOK_A } } }
  tenant_b:
    tenant: globex
    verify_url: /api/me
    auth:
      env: { Authorization: { var: TOK_B } }
      refresh: [` + strconv.Quote(exe) + `, "-test.run=^TestHelperExecRefresh$"]
canaries:
  tenant_a: ["canary-refresh-1"]
`))
	if err != nil {
		t.Fatal(err)
	}

	var recsA []trace.Record
	var recsB []trace.Record
	for i := 1; i <= 6; i++ {
		pathA := "/api/res" + strconv.Itoa(i) + "/10"
		pathB := "/api/res" + strconv.Itoa(i) + "/20"
		recsA = append(recsA, makeExecRecord(t, "tenant_a", pathA, `{"id":10,"secret":"canary-refresh-1"}`, i))
		recsB = append(recsB, makeExecRecord(t, "tenant_b", pathB, `{"id":20,"secret":"globex"}`, i))
	}

	creds := map[string]*auth.Credentials{
		"tenant_a": {ActorID: "tenant_a", Headers: map[string]string{"Authorization": "Bearer secret-token-a"}},
		"tenant_b": {ActorID: "tenant_b", Headers: map[string]string{"Authorization": "Bearer expired-tok-b"}},
	}
	res := Run(context.Background(), Options{
		Config:      cfg,
		Credentials: creds,
		Workers:     4,
		BaseEnv:     append(os.Environ(), "GO_WANT_EXEC_REFRESH=1", "EXEC_REFRESH_COUNT_FILE="+countFile),
		TraceA:      recsA,
		TraceB:      recsB,
	})
	if res.ExitCode != 0 || res.Balance.Pass != 6 {
		t.Fatalf("expected exit 0 with 6 PASS after single-flight refresh, got exit=%d bal=%+v errs=%+v", res.ExitCode, res.Balance, res.IntegrityErrors)
	}
	rawCnt, _ := os.ReadFile(countFile)
	if len(rawCnt) != 1 {
		t.Fatalf("expected refresh command called once under concurrency, called %d times", len(rawCnt))
	}

	// Failed refresh -> AUTH_BROKEN exit 2.
	resFail := Run(context.Background(), Options{
		Config:      cfg,
		Credentials: creds,
		Workers:     2,
		BaseEnv:     append(os.Environ(), "GO_WANT_EXEC_REFRESH=1", "EXEC_REFRESH_MODE=fail"),
		TraceA:      recsA,
		TraceB:      recsB,
	})
	if resFail.ExitCode != 2 {
		t.Fatalf("expected exit 2 AUTH_BROKEN when refresh fails, got %+v", resFail)
	}
}

func TestScenario16_CookieJarCSRFCleanPass(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		cookieHdr := r.Header.Get("Cookie")
		isA := strings.Contains(cookieHdr, "sid=sess-a")
		isB := strings.Contains(cookieHdr, "sid=sess-b")
		switch r.URL.Path {
		case "/api/csrf":
			if isA {
				http.SetCookie(w, &http.Cookie{Name: "csrftoken", Value: "csrf-a-rot", Path: "/"})
			} else if isB {
				http.SetCookie(w, &http.Cookie{Name: "csrftoken", Value: "csrf-b-rot", Path: "/"})
			}
			w.WriteHeader(http.StatusNoContent)
		case "/api/me":
			if isA {
				_, _ = io.WriteString(w, `{"id":1}`)
			} else if isB {
				_, _ = io.WriteString(w, `{"id":2}`)
			} else {
				w.WriteHeader(http.StatusUnauthorized)
			}
		case "/api/docs/10":
			if r.Method == http.MethodGet && isA {
				_, _ = io.WriteString(w, `{"id":10,"title":"canary-csrf-doc"}`)
				return
			}
			if r.Method == http.MethodPatch {
				// CSRF check first (returns 403 if wrong CSRF), then Tenant AuthZ check (returns 403 for B -> R_B probe must pass!).
				if !isB || r.Header.Get("X-CSRF-Token") != "csrf-b-rot" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusForbidden)
		case "/api/docs/20":
			if r.Method == http.MethodGet && isB {
				_, _ = io.WriteString(w, `{"id":20,"title":"globex-doc"}`)
				return
			}
			if r.Method == http.MethodPatch && isB && r.Header.Get("X-CSRF-Token") == "csrf-b-rot" {
				_, _ = io.WriteString(w, `{"id":20,"title":"globex-updated"}`)
				return
			}
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg, err := config.ParseConfig([]byte(`
schema_version: 1
target: { base_url: ` + srv.URL + `, ephemeral: true }
actors:
  tenant_a:
    tenant: acme
    verify_url: /api/me
    auth:
      env: { Cookie: { var: C_A } }
      session_mode: cookie_jar
      csrf: { cookie_name: csrftoken, header_name: X-CSRF-Token, bootstrap_url: /api/csrf }
  tenant_b:
    tenant: globex
    verify_url: /api/me
    auth:
      env: { Cookie: { var: C_B } }
      session_mode: cookie_jar
      csrf: { cookie_name: csrftoken, header_name: X-CSRF-Token, bootstrap_url: /api/csrf }
canaries:
  tenant_a: ["canary-csrf-doc"]
`))
	if err != nil {
		t.Fatal(err)
	}
	res := Run(context.Background(), Options{
		Config:         cfg,
		AllowMutations: true,
		Profile:        "nightly-deep",
		Credentials: map[string]*auth.Credentials{
			"tenant_a": {ActorID: "tenant_a", Headers: map[string]string{"Cookie": "sid=sess-a"}},
			"tenant_b": {ActorID: "tenant_b", Headers: map[string]string{"Cookie": "sid=sess-b"}},
		},
		TraceA: []trace.Record{
			makeExecRecord(t, "tenant_a", "/api/docs/10", `{"id":10,"title":"canary-csrf-doc"}`, 1),
			makeMutRecord(t, "tenant_a", http.MethodPatch, "/api/docs/10", 200, `{"title":"upd"}`, `{"id":10,"title":"upd"}`, 2),
		},
		TraceB: []trace.Record{
			makeExecRecord(t, "tenant_b", "/api/docs/20", `{"id":20,"title":"globex-doc"}`, 1),
			makeMutRecord(t, "tenant_b", http.MethodPatch, "/api/docs/20", 200, `{"title":"upd-b"}`, `{"id":20,"title":"upd-b"}`, 2),
		},
	})
	if res.ExitCode != 0 || res.Balance.Pass != 2 || res.Balance.Inconclusive != 0 {
		t.Fatalf("expected exit 0 PASS with cookie_jar CSRF control probe, got exit=%d bal=%+v errs=%+v", res.ExitCode, res.Balance, res.IntegrityErrors)
	}
}
