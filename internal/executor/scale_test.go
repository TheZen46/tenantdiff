// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheZen46/tenantdiff/internal/config"
	"github.com/TheZen46/tenantdiff/internal/oracle"
	"github.com/TheZen46/tenantdiff/internal/trace"
)

// TestScale_120Routes_ZeroFPR_And_ThreeRealVulns exercises 120 distinct routes under realistic
// 5-25ms server jitter, 8 concurrent workers, and mixed public/shared/empty/429/BOLA/TD006 surfaces.
func TestScale_120Routes_ZeroFPR_And_ThreeRealVulns(t *testing.T) {
	const (
		totalPrivate   = 80
		totalShared    = 10
		totalMe        = 8
		totalEmpty     = 8
		totalSoftDeny  = 5
		totalPolicy    = 4
		totalRateLimit = 2
		totalVulns     = 3
	)
	if totalPrivate+totalShared+totalMe+totalEmpty+totalSoftDeny+totalPolicy+totalRateLimit+totalVulns != 120 {
		t.Fatal("route categories must sum to 120")
	}

	uuidA := "aaaa1111-1111-4111-8111-111111111111"
	uuidB := "bbbb2222-2222-4222-8222-222222222222"

	var reqCount atomic.Int64
	var rngMu sync.Mutex
	prng := rand.New(rand.NewPCG(42, 7))
	jitter := func() {
		rngMu.Lock()
		d := time.Duration(5+prng.IntN(21)) * time.Millisecond
		rngMu.Unlock()
		time.Sleep(d)
	}

	var presetMu sync.Mutex
	presetOwner := map[string]string{"7001": uuidA, "7002": uuidB}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqCount.Add(1)
		jitter()
		w.Header().Set("Content-Type", "application/json")
		auth := r.Header.Get("Authorization")
		actor := ""
		switch auth {
		case "Bearer scale-tok-a":
			actor = "tenant_a"
		case "Bearer scale-tok-b":
			actor = "tenant_b"
		}
		p := r.URL.Path

		if p == "/users/me" {
			if actor == "tenant_a" {
				_, _ = io.WriteString(w, `{"data":{"id":"`+uuidA+`"}}`)
				return
			}
			if actor == "tenant_b" {
				_, _ = io.WriteString(w, `{"data":{"id":"`+uuidB+`"}}`)
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		// 3 real vulnerabilities:
		// 1) Read BOLA TD001 (/api/scale/vuln/read/5001)
		if p == "/api/scale/vuln/read/5001" {
			if actor == "" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_, _ = io.WriteString(w, `{"id":5001,"secret":"scale-canary-acme-9911"}`)
			return
		}
		// 2) Hybrid-Swap BOLA TD001 (/orgs/<slug>/scale-hs/6001)
		if p == "/orgs/acme/scale-hs/6001" {
			if actor == "tenant_a" {
				_, _ = io.WriteString(w, `{"id":6001,"org":"acme","secret":"scale-canary-hs-8822"}`)
				return
			}
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if p == "/orgs/globex/scale-hs/6001" {
			if actor == "tenant_b" {
				// Vulnerable: leaks acme leaf 6001 whenever org slug is switched to globex!
				_, _ = io.WriteString(w, `{"id":6001,"org":"acme","secret":"scale-canary-hs-8822"}`)
				return
			}
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if p == "/orgs/globex/scale-hs/6002" {
			if actor == "tenant_b" {
				_, _ = io.WriteString(w, `{"id":6002,"org":"globex","secret":"globex-hs-safe"}`)
				return
			}
			w.WriteHeader(http.StatusForbidden)
			return
		}
		// 3) TD006 FK-Injection (/api/scale/presets/{7001|7002})
		if strings.HasPrefix(p, "/api/scale/presets/") {
			pid := strings.TrimPrefix(p, "/api/scale/presets/")
			presetMu.Lock()
			defer presetMu.Unlock()
			owner, exists := presetOwner[pid]
			if !exists {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			callerUUID := ""
			if actor == "tenant_a" {
				callerUUID = uuidA
			} else if actor == "tenant_b" {
				callerUUID = uuidB
			}
			if callerUUID == "" || owner != callerUUID {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if r.Method == http.MethodGet {
				_, _ = io.WriteString(w, `{"data":{"id":`+pid+`,"title":"preset-`+pid+`","user":"`+owner+`"}}`)
				return
			}
			if r.Method == http.MethodPatch {
				var body map[string]string
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if newOwner, ok := body["user"]; ok && newOwner != "" {
					presetOwner[pid] = newOwner
				}
				_, _ = io.WriteString(w, `{"data":{"id":`+pid+`,"title":"preset-`+pid+`","user":"`+presetOwner[pid]+`"}}`)
				return
			}
		}

		// 80 isolated private routes
		if strings.HasPrefix(p, "/api/scale/priv-") {
			segs := strings.Split(strings.TrimPrefix(p, "/api/scale/"), "/")
			if len(segs) == 2 {
				idNum, _ := strconv.Atoi(segs[1])
				if idNum < 2000 && actor == "tenant_a" {
					_, _ = io.WriteString(w, fmt.Sprintf(`{"id":%d,"owner":"acme","tag":"priv-a"}`, idNum))
					return
				}
				if idNum >= 2000 && actor == "tenant_b" {
					_, _ = io.WriteString(w, fmt.Sprintf(`{"id":%d,"owner":"globex","tag":"priv-b"}`, idNum))
					return
				}
			}
			w.WriteHeader(http.StatusForbidden)
			return
		}
		// 10 shared-data identical payload routes (not in shared_endpoints)
		if strings.HasPrefix(p, "/api/scale/shared/") {
			if actor == "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			idx := strings.TrimPrefix(p, "/api/scale/shared/")
			_, _ = io.WriteString(w, `{"catalog":"tier-standard","slot":"`+idx+`","active":true}`)
			return
		}
		// 8 /me-style own-resource-collision routes
		if strings.HasPrefix(p, "/api/scale/profile/") {
			if actor == "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = io.WriteString(w, `{"profile":"`+actor+`","uid":"uuid-`+actor+`-9911"}`)
			return
		}
		// 8 empty 2xx JSON routes
		if strings.HasPrefix(p, "/api/scale/empty/") {
			if actor == "" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if strings.HasSuffix(p, "/0") || strings.HasSuffix(p, "/2") {
				_, _ = io.WriteString(w, `{"data":[]}`)
			} else {
				_, _ = io.WriteString(w, `[]`)
			}
			return
		}
		// 5 soft-deny 200 ok:false routes
		if strings.HasPrefix(p, "/api/scale/soft-deny/") {
			if actor == "tenant_a" {
				_, _ = io.WriteString(w, `{"ok":true,"data":{"id":11,"code":"acme-only-item"}}`)
				return
			}
			_, _ = io.WriteString(w, `{"ok":false,"error":"forbidden"}`)
			return
		}
		// 4 declared policy.shared_endpoints routes
		if strings.HasPrefix(p, "/api/scale/policy-public/") {
			_, _ = io.WriteString(w, `{"public":true,"version":"1.0"}`)
			return
		}
		// 2 isolated 429 burst routes
		if strings.HasPrefix(p, "/api/scale/ratelimit/") {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	cfgYAML := `
schema_version: 1
target:
  base_url: ` + srv.URL + `
  ephemeral: true
actors:
  tenant_a:
    tenant: acme
    verify_url: /users/me
    auth: { env: { Authorization: { var: SCALE_TOK_A, prefix: "Bearer " } } }
  tenant_b:
    tenant: globex
    verify_url: /users/me
    auth: { env: { Authorization: { var: SCALE_TOK_B, prefix: "Bearer " } } }
tenant_context:
  path_slots: ["org_slug"]
  values:
    org_slug:
      tenant_a: acme
      tenant_b: globex
canaries:
  tenant_a:
    - name: scale_read_canary
      value: "scale-canary-acme-9911"
    - name: scale_hs_canary
      value: "scale-canary-hs-8822"
policy:
  shared_endpoints:
    - "GET /api/scale/policy-public/0"
    - "GET /api/scale/policy-public/1"
    - "GET /api/scale/policy-public/2"
    - "GET /api/scale/policy-public/3"
  max_inconclusive_ratio: 0.20
`
	cfg, err := config.ParseConfig([]byte(cfgYAML))
	if err != nil {
		t.Fatal(err)
	}

	var traceA, traceB []trace.Record
	seqA, seqB := 1, 1
	addA := func(method, path, hint, reqBody, resBody string) {
		r := makeMutRecord(t, "tenant_a", method, path, 200, reqBody, resBody, seqA)
		r.RouteHint = hint
		traceA = append(traceA, r)
		seqA++
	}
	addB := func(method, path, hint, reqBody, resBody string) {
		r := makeMutRecord(t, "tenant_b", method, path, 200, reqBody, resBody, seqB)
		r.RouteHint = hint
		traceB = append(traceB, r)
		seqB++
	}

	for i := 0; i < totalPrivate; i++ {
		pA := fmt.Sprintf("/api/scale/priv-%d/%d", i, 1000+i)
		pB := fmt.Sprintf("/api/scale/priv-%d/%d", i, 2000+i)
		addA(http.MethodGet, pA, "", "", fmt.Sprintf(`{"id":%d,"owner":"acme","tag":"priv-a"}`, 1000+i))
		addB(http.MethodGet, pB, "", "", fmt.Sprintf(`{"id":%d,"owner":"globex","tag":"priv-b"}`, 2000+i))
	}
	for i := 0; i < totalShared; i++ {
		p := fmt.Sprintf("/api/scale/shared/%d", i)
		addA(http.MethodGet, p, p, "", fmt.Sprintf(`{"catalog":"tier-standard","slot":"%d","active":true}`, i))
		addB(http.MethodGet, p, p, "", fmt.Sprintf(`{"catalog":"tier-standard","slot":"%d","active":true}`, i))
	}
	for i := 0; i < totalMe; i++ {
		p := fmt.Sprintf("/api/scale/profile/%d", i)
		addA(http.MethodGet, p, p, "", `{"profile":"tenant_a","uid":"uuid-tenant_a-9911"}`)
		addB(http.MethodGet, p, p, "", `{"profile":"tenant_b","uid":"uuid-tenant_b-9911"}`)
	}
	for i := 0; i < totalEmpty; i++ {
		p := fmt.Sprintf("/api/scale/empty/%d", i)
		body := `[]`
		if i == 0 || i == 2 {
			body = `{"data":[]}`
		}
		addA(http.MethodGet, p, p, "", body)
		addB(http.MethodGet, p, p, "", body)
	}
	for i := 0; i < totalSoftDeny; i++ {
		p := fmt.Sprintf("/api/scale/soft-deny/%d", i)
		addA(http.MethodGet, p, p, "", `{"ok":true,"data":{"id":11,"code":"acme-only-item"}}`)
		addB(http.MethodGet, p, p, "", `{"ok":true,"data":{"id":22,"code":"globex-only-item"}}`)
	}
	for i := 0; i < totalPolicy; i++ {
		p := fmt.Sprintf("/api/scale/policy-public/%d", i)
		addA(http.MethodGet, p, p, "", `{"public":true,"version":"1.0"}`)
	}
	for i := 0; i < totalRateLimit; i++ {
		p := fmt.Sprintf("/api/scale/ratelimit/%d", i)
		addA(http.MethodGet, p, p, "", `{"id":1,"note":"was-alive-at-record"}`)
	}

	// 3 real vulnerabilities (Read TD001, Hybrid-Swap TD001, TD006 FK-injection paired via GET /api/scale/presets/7001).
	addA(http.MethodGet, "/api/scale/vuln/read/5001", "", "", `{"id":5001,"secret":"scale-canary-acme-9911"}`)
	addA(http.MethodGet, "/orgs/acme/scale-hs/6001", "", "", `{"id":6001,"org":"acme","secret":"scale-canary-hs-8822"}`)
	addB(http.MethodGet, "/orgs/globex/scale-hs/6002", "", "", `{"id":6002,"org":"globex","secret":"globex-hs-safe"}`)

	// Note: GET /api/scale/presets/7001 pairs PATCH /api/scale/presets/7001 (GET is 1 of the 80+? Wait: keep total unique route groups == 120!).
	// Let's keep GET /api/scale/presets/7001 accounted inside totalPrivate? Currently priv (80)+shared(10)+me(8)+empty(8)+soft(5)+policy(4)+429(2) = 117.
	// Adding GET /vuln/read/5001 + GET /orgs/.../6001 + PATCH /presets/7001 = 120! Wait: GET /presets/7001 would be route #121!
	// Let's instead read GET /presets/7001 in TraceA and adjust totalPrivate check cleanly? Wait: keeping 120 total routes exact:
	// Replace 1 isolated private route or note GET /presets/7001 + PATCH /presets/7001 cleanly: let's add GET /api/scale/presets/7001 AND trim 1 priv route (79 priv + 1 preset GET = 80 private GETs!).
	traceA = traceA[1:] // swap priv-0 GET (keep total unique routes exactly 120!)
	addA(http.MethodGet, "/api/scale/presets/7001", "", "", `{"data":{"id":7001,"title":"preset-7001","user":"`+uuidA+`"}}`)
	addB(http.MethodGet, "/api/scale/presets/7002", "", "", `{"data":{"id":7002,"title":"preset-7002","user":"`+uuidB+`"}}`)
	addA(http.MethodPatch, "/api/scale/presets/7001", "", `{"title":"preset-7001"}`, `{"data":{"id":7001,"title":"preset-7001","user":"`+uuidA+`"}}`)
	addB(http.MethodPatch, "/api/scale/presets/7002", "", `{"title":"preset-7002"}`, `{"data":{"id":7002,"title":"preset-7002","user":"`+uuidB+`"}}`)

	creds := map[string]*config.Config{} // placeholder unused
	_ = creds
	envLookup := func(k string) (string, bool) {
		switch k {
		case "SCALE_TOK_A":
			return "scale-tok-a", true
		case "SCALE_TOK_B":
			return "scale-tok-b", true
		default:
			return "", false
		}
	}

	runtime.GC()
	goroutinesBefore := runtime.NumGoroutine()
	var memBefore runtime.MemStats
	runtime.ReadMemStats(&memBefore)

	start := time.Now()
	res := Run(context.Background(), Options{
		Config:         cfg,
		TraceA:         traceA,
		TraceB:         traceB,
		Profile:        "pr-gate",
		Workers:        8,
		Budget:         90 * time.Second,
		AllowMutations: true,
		EnvLookup:      envLookup,
	})
	elapsed := time.Since(start)
	srv.Close()

	for i := 0; i < 20; i++ {
		runtime.GC()
		if runtime.NumGoroutine() <= goroutinesBefore+2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	goroutinesAfter := runtime.NumGoroutine()
	var memAfter runtime.MemStats
	runtime.ReadMemStats(&memAfter)

	t.Logf("120-route scale benchmark: elapsed=%s requests=%d total_routes=%d evaluated=%d confirmed=%d suspected=%d pass=%d empty=%d policy=%d inconclusive=%d unverified_ratio=%.2f%% heap_alloc_kb=%d goroutines=%d->%d",
		elapsed, reqCount.Load(), res.Balance.TotalUniqueRoutes, res.Balance.Evaluated, res.Balance.Confirmed,
		res.Balance.Suspected, res.Balance.Pass, res.Balance.SkippedEmpty, res.Balance.SkippedPolicy,
		res.Balance.Inconclusive, res.Balance.UnverifiedRatio*100, (memAfter.TotalAlloc-memBefore.TotalAlloc)/1024,
		goroutinesBefore, goroutinesAfter)

	if res.ExitCode != 1 || res.Balance.TotalUniqueRoutes != 120 {
		t.Fatalf("expected ExitCode=1 TotalUniqueRoutes=120, got exit=%d balance=%+v errs=%+v", res.ExitCode, res.Balance, res.IntegrityErrors)
	}
	if res.Balance.Confirmed != 3 || res.Balance.Suspected != 0 || res.Balance.SkippedEmpty != 8 ||
		res.Balance.SkippedPolicy != 4 || res.Balance.Inconclusive != 2 {
		t.Fatalf("unexpected 120-route balance breakdown: %+v", res.Balance)
	}
	if elapsed >= 90*time.Second {
		t.Fatalf("120-route stress run exceeded 90s budget: %s", elapsed)
	}
	if goroutinesAfter > goroutinesBefore+4 {
		t.Fatalf("potential goroutine leak: before=%d after=%d", goroutinesBefore, goroutinesAfter)
	}

	var confirmedTD001, confirmedTD006 int
	for _, f := range res.Findings {
		if f.Status == oracle.StatusConfirmed {
			switch f.RuleID {
			case oracle.RuleBOLARead:
				confirmedTD001++
			case oracle.RuleBOLAFKInjection:
				confirmedTD006++
			default:
				t.Fatalf("unexpected CONFIRMED rule in 120-route test: %+v", f)
			}
		}
	}
	if confirmedTD001 != 2 || confirmedTD006 != 1 {
		t.Fatalf("expected 2x TD001 and 1x TD006, got td001=%d td006=%d", confirmedTD001, confirmedTD006)
	}
}
