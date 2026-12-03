// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheZen46/tenantdiff/internal/recorder"
	"github.com/TheZen46/tenantdiff/internal/report"
)

func buildTestBinary(t *testing.T) string {
	t.Helper()
	binName := "tenantdiff"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), binName)
	cmd := exec.Command("go", "build", "-o", binPath, ".")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("failed to compile tenantdiff binary: %v\n%s", err, string(out))
	}
	return binPath
}

func runBinary(t *testing.T, binPath string, extraEnv []string, args ...string) (int, string, string) {
	t.Helper()
	cmd := exec.Command(binPath, args...)
	cmd.Env = append(os.Environ(), extraEnv...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if err == nil {
		return 0, stdout.String(), stderr.String()
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), stdout.String(), stderr.String()
	}
	t.Fatalf("exec failed unexpectedly: %v", err)
	return -1, "", ""
}

func reserveFreeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func recordActorTraffic(t *testing.T, upstreamURL, listenAddr, outFile, actor, authHeader, path string) {
	t.Helper()
	recCtx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	var recErr bytes.Buffer
	go func() {
		done <- run(recCtx, []string{
			"record",
			"--upstream", upstreamURL,
			"--listen", listenAddr,
			"--out", outFile,
			"--actor", actor,
		}, io.Discard, &recErr)
	}()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", listenAddr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	req, err := http.NewRequest(http.MethodGet, "http://"+listenAddr+path, nil)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	req.Header.Set("Authorization", authHeader)
	req.Header.Set(recorder.ActorHeader, actor)
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		cancel()
		t.Fatalf("proxied GET failed (%s): %v\nstderr=%s", path, err, recErr.String())
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	client.CloseIdleConnections()

	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("record exited with %d: %s", code, recErr.String())
	}
}

func TestCLI_VersionBinary(t *testing.T) {
	bin := buildTestBinary(t)
	code, stdout, stderr := runBinary(t, bin, nil, "version")
	if code != 0 || !strings.Contains(stdout, "tenantdiff ") || stderr != "" {
		t.Fatalf("unexpected version output: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestCLI_RecordThenCheck_PassAndFailAndJSON(t *testing.T) {
	bin := buildTestBinary(t)
	dir := t.TempDir()

	const (
		tokA      = "tok-secret-alpha-e2e-1111"
		tokB      = "tok-secret-beta-e2e-2222"
		canaryVal = "canary-invoice-secret-xyz99"
	)

	var vulnerable atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHdr := r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/me":
			switch authHdr {
			case "Bearer " + tokA:
				_, _ = io.WriteString(w, `{"actor":"tenant_a"}`)
			case "Bearer " + tokB:
				_, _ = io.WriteString(w, `{"actor":"tenant_b"}`)
			default:
				w.WriteHeader(http.StatusUnauthorized)
			}
		case "/api/invoices/101":
			if authHdr == "Bearer "+tokA || (authHdr == "Bearer "+tokB && vulnerable.Load()) {
				_, _ = io.WriteString(w, fmt.Sprintf(`{"id":101,"owner":"acme","secret_note":%q}`, canaryVal))
				return
			}
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"error":"forbidden"}`)
		case "/api/invoices/202":
			if authHdr == "Bearer "+tokB {
				_, _ = io.WriteString(w, `{"id":202,"owner":"globex","secret_note":"globex-own-note"}`)
				return
			}
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	traceA := filepath.Join(dir, "trace_a.jsonl")
	traceB := filepath.Join(dir, "trace_b.jsonl")
	recordActorTraffic(t, srv.URL, reserveFreeLoopbackAddr(t), traceA, "tenant_a", "Bearer "+tokA, "/api/invoices/101")
	recordActorTraffic(t, srv.URL, reserveFreeLoopbackAddr(t), traceB, "tenant_b", "Bearer "+tokB, "/api/invoices/202")

	// Verify recorded traces themselves contain zero raw Authorization tokens.
	rawTraceA, err := os.ReadFile(traceA)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawTraceA), tokA) {
		t.Fatalf("recorded trace_a leaked raw auth token")
	}

	cfgPath := filepath.Join(dir, "tenantdiff.yaml")
	cfgYAML := fmt.Sprintf(`
schema_version: 1
target:
  base_url: %q
actors:
  tenant_a:
    tenant: "acme"
    verify_url: "/api/me"
    auth:
      env:
        Authorization:
          var: "TENANT_A_TOKEN"
          prefix: "Bearer "
  tenant_b:
    tenant: "globex"
    verify_url: "/api/me"
    auth:
      env:
        Authorization:
          var: "TENANT_B_TOKEN"
          prefix: "Bearer "
canaries:
  tenant_a:
    - name: invoice_secret_canary
      value: %q
policy:
  baseline: %q
`, srv.URL, canaryVal, filepath.Join(dir, "missing.baseline.json"))
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	env := []string{
		"TENANT_A_TOKEN=" + tokA,
		"TENANT_B_TOKEN=" + tokB,
	}

	// Case A: Secure mode -> exit 0 PASS.
	vulnerable.Store(false)
	code, stdout, stderr := runBinary(t, bin, env,
		"check", "--config", cfgPath, "--trace-a", traceA, "--trace-b", traceB)
	if code != 0 || !strings.Contains(stdout, "verdict=PASS") || !strings.Contains(stdout, "Coverage Balance") {
		t.Fatalf("expected exit 0 PASS, got code=%d\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}

	// Case B: Vulnerable mode (terminal) -> exit 1 CONFIRMED TD001 with sanitized PoC and zero secrets.
	vulnerable.Store(true)
	code, stdout, stderr = runBinary(t, bin, env,
		"check", "--config", cfgPath, "--trace-a", traceA, "--trace-b", traceB, "--profile", "pr-gate")
	if code != 1 {
		t.Fatalf("expected exit 1 FAIL, got code=%d\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
	for _, want := range []string{"[CONFIRMED] TD001", "invoice_secret_canary", "$TENANT_B_TOKEN", "curl -sS"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("terminal output missing %q:\n%s", want, stdout)
		}
	}
	for _, secret := range []string{tokA, tokB, canaryVal} {
		if strings.Contains(stdout, secret) || strings.Contains(stderr, secret) {
			t.Fatalf("CLI output leaked raw secret %q", secret)
		}
	}

	// Case C: Vulnerable mode (--format json --out) -> exit 1 + valid v1.0 JSON file, zero secrets.
	jsonOutPath := filepath.Join(dir, "report.json")
	code, stdout, stderr = runBinary(t, bin, env,
		"check", "--config", cfgPath, "--trace-a", traceA, "--trace-b", traceB, "--format", "json", "--out", jsonOutPath)
	if code != 1 {
		t.Fatalf("expected exit 1 for JSON report, got code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	rawJSON, err := os.ReadFile(jsonOutPath)
	if err != nil {
		t.Fatalf("read --out json: %v", err)
	}
	var doc report.JSONDocument
	if err := json.Unmarshal(rawJSON, &doc); err != nil {
		t.Fatalf("unmarshal --out json: %v", err)
	}
	if doc.SchemaVersion != report.JSONSchemaVersion || doc.Result.ExitCode != 1 || len(doc.PoCs) == 0 {
		t.Fatalf("unexpected JSON document: %+v", doc)
	}
	for _, secret := range []string{tokA, tokB, canaryVal} {
		if strings.Contains(string(rawJSON), secret) || strings.Contains(stdout, secret) || strings.Contains(stderr, secret) {
			t.Fatalf("JSON output leaked raw secret %q", secret)
		}
	}
}

func TestCLI_Exit2IntegrityErrors(t *testing.T) {
	bin := buildTestBinary(t)
	dir := t.TempDir()

	// 1. Missing required --config -> exit 2.
	code, _, stderr := runBinary(t, bin, nil, "check", "--trace-a", "missing.jsonl")
	if code != 2 || !strings.Contains(stderr, "--config and --trace-a are required") {
		t.Fatalf("expected exit 2 missing flag error, got code=%d stderr=%q", code, stderr)
	}

	validTrace := filepath.Join(dir, "ok.jsonl")
	if err := os.WriteFile(validTrace, []byte(`{"actor":"tenant_a","method":"GET","url":"http://127.0.0.1:9/api/items/1","status":200,"res_body":{"id":1},"schema_v":1}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. Missing auth env var -> exit 2.
	cfgEnvPath := filepath.Join(dir, "cfg_env.yaml")
	if err := os.WriteFile(cfgEnvPath, []byte(`
schema_version: 1
target:
  base_url: "http://127.0.0.1:9"
actors:
  tenant_a:
    tenant: "acme"
    verify_url: "/api/me"
    auth:
      env:
        Authorization:
          var: "MISSING_TD_TEST_TOKEN_A"
          prefix: "Bearer "
  tenant_b:
    tenant: "globex"
    verify_url: "/api/me"
    auth:
      env:
        Authorization:
          var: "MISSING_TD_TEST_TOKEN_B"
          prefix: "Bearer "
canaries:
  tenant_a: ["canary-val-123456"]
`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runBinary(t, bin, nil, "check", "--config", cfgEnvPath, "--trace-a", validTrace)
	if code != 2 || !strings.Contains(stderr, "MISSING_AUTH_ENV") {
		t.Fatalf("expected exit 2 MISSING_AUTH_ENV, got code=%d stderr=%q", code, stderr)
	}

	// 3. Zero canaries & no --trace-b -> exit 2 INSUFFICIENT_ORACLE_INPUT.
	cfgNoCanary := filepath.Join(dir, "cfg_nocanary.yaml")
	if err := os.WriteFile(cfgNoCanary, []byte(`
schema_version: 1
target:
  base_url: "http://127.0.0.1:9"
actors:
  tenant_a:
    tenant: "acme"
    verify_url: "/api/me"
    auth:
      env:
        Authorization:
          var: "TD_PRESENT_TOKEN"
          prefix: "Bearer "
  tenant_b:
    tenant: "globex"
    verify_url: "/api/me"
    auth:
      env:
        Authorization:
          var: "TD_PRESENT_TOKEN"
          prefix: "Bearer "
`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runBinary(t, bin, []string{"TD_PRESENT_TOKEN=ok"}, "check", "--config", cfgNoCanary, "--trace-a", validTrace)
	if code != 2 || !strings.Contains(stderr, "INSUFFICIENT_ORACLE_INPUT") {
		t.Fatalf("expected exit 2 INSUFFICIENT_ORACLE_INPUT, got code=%d stderr=%q", code, stderr)
	}

	// 4. Secret in trace with --strict -> exit 2 SECRET_IN_TRACE.
	secretTrace := filepath.Join(dir, "secret.jsonl")
	if err := os.WriteFile(secretTrace, []byte(`{"actor":"tenant_a","method":"GET","url":"http://127.0.0.1:9/api/items/1","status":200,"req_headers":{"Authorization":"Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig"},"res_body":{"id":1},"schema_v":1}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runBinary(t, bin, []string{"MISSING_TD_TEST_TOKEN_A=ok", "MISSING_TD_TEST_TOKEN_B=ok"}, "check", "--strict", "--config", cfgEnvPath, "--trace-a", secretTrace)
	if code != 2 || !strings.Contains(stderr, "SECRET_IN_TRACE") {
		t.Fatalf("expected exit 2 SECRET_IN_TRACE, got code=%d stderr=%q", code, stderr)
	}
}

func TestCLI_SARIFAndAllowMutationsBinary(t *testing.T) {
	bin := buildTestBinary(t)
	dir := t.TempDir()

	docTitle := "acme-original"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHdr := r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/me":
			switch authHdr {
			case "Bearer tok-a-mut":
				_, _ = io.WriteString(w, `{"actor":"tenant_a"}`)
			case "Bearer tok-b-mut":
				_, _ = io.WriteString(w, `{"actor":"tenant_b"}`)
			default:
				w.WriteHeader(http.StatusUnauthorized)
			}
		case "/api/docs/10":
			if r.Method == http.MethodGet {
				if authHdr != "Bearer tok-a-mut" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				_, _ = io.WriteString(w, fmt.Sprintf(`{"id":10,"title":%q}`, docTitle))
				return
			}
			if r.Method == http.MethodPatch {
				var body map[string]string
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				docTitle = body["title"]
				_, _ = io.WriteString(w, fmt.Sprintf(`{"id":10,"title":%q}`, docTitle))
				return
			}
		case "/api/docs/20":
			_, _ = io.WriteString(w, `{"id":20,"title":"globex-doc"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfgPath := filepath.Join(dir, "tenantdiff.yaml")
	if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf(`
schema_version: 1
target:
  base_url: %q
  write_canary: "td-cli-mut-canary"
actors:
  tenant_a:
    tenant: "acme"
    verify_url: "/api/me"
    auth:
      env:
        Authorization:
          var: "TD_MUT_A"
          prefix: "Bearer "
  tenant_b:
    tenant: "globex"
    verify_url: "/api/me"
    auth:
      env:
        Authorization:
          var: "TD_MUT_B"
          prefix: "Bearer "
canaries:
  tenant_a: ["acme-original"]
policy:
  baseline: %q
`, srv.URL, filepath.Join(dir, "none.baseline.json"))), 0o600); err != nil {
		t.Fatal(err)
	}

	traceA := filepath.Join(dir, "trace_a.jsonl")
	if err := os.WriteFile(traceA, []byte(strings.Join([]string{
		`{"actor":"tenant_a","method":"GET","url":"` + srv.URL + `/api/docs/10","status":200,"res_body":{"id":10,"title":"acme-original"},"schema_v":1}`,
		`{"actor":"tenant_a","method":"PATCH","url":"` + srv.URL + `/api/docs/10","status":200,"req_body":{"title":"changed"},"res_body":{"id":10,"title":"changed"},"schema_v":1}`,
	}, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	traceB := filepath.Join(dir, "trace_b.jsonl")
	if err := os.WriteFile(traceB, []byte(
		`{"actor":"tenant_b","method":"GET","url":"`+srv.URL+`/api/docs/20","status":200,"res_body":{"id":20,"title":"globex-doc"},"schema_v":1}`+"\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}

	env := []string{"TD_MUT_A=tok-a-mut", "TD_MUT_B=tok-b-mut"}

	// 1. Guard: --allow-mutations without --trace-b -> exit 2.
	code, _, stderr := runBinary(t, bin, env, "check", "--allow-mutations", "--config", cfgPath, "--trace-a", traceA)
	if code != 2 || !strings.Contains(stderr, "MUTATIONS_REQUIRE_TRACE_B") {
		t.Fatalf("expected exit 2 MUTATIONS_REQUIRE_TRACE_B, got code=%d stderr=%q", code, stderr)
	}

	// 2. Live --allow-mutations + --format sarif --out -> exit 1 + valid SARIF 2.1.0 with TD005.
	sarifPath := filepath.Join(dir, "tenantdiff.sarif")
	code, _, stderr = runBinary(t, bin, env,
		"check", "--allow-mutations", "--config", cfgPath, "--trace-a", traceA, "--trace-b", traceB, "--format", "sarif", "--out", sarifPath)
	if code != 1 {
		t.Fatalf("expected exit 1 on vulnerable PATCH + SARIF, got code=%d stderr=%q", code, stderr)
	}
	rawSARIF, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatalf("read sarif output: %v", err)
	}
	var parsed struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []struct {
				RuleID              string            `json:"ruleId"`
				Level               string            `json:"level"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(rawSARIF, &parsed); err != nil {
		t.Fatalf("invalid SARIF JSON: %v\n%s", err, string(rawSARIF))
	}
	if parsed.Version != report.SARIFVersion || len(parsed.Runs) != 1 || len(parsed.Runs[0].Results) != 1 {
		t.Fatalf("unexpected SARIF structure: %+v", parsed)
	}
	res0 := parsed.Runs[0].Results[0]
	if res0.RuleID != "TD005" || res0.Level != "error" || res0.PartialFingerprints["tenantdiff/v1"] == "" {
		t.Fatalf("unexpected SARIF finding: %+v", res0)
	}
	for _, secret := range []string{"tok-a-mut", "tok-b-mut", "acme-original"} {
		if strings.Contains(string(rawSARIF), secret) {
			t.Fatalf("SARIF leaked raw secret/canary %q:\n%s", secret, string(rawSARIF))
		}
	}
}

func TestCLI_ImportHARToCheckEndToEnd(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/me":
			if r.Header.Get("Authorization") == "Bearer tok-a-har" {
				_, _ = io.WriteString(w, `{"id":1}`)
				return
			}
			_, _ = io.WriteString(w, `{"id":2}`)
		case "/api/items/101":
			_, _ = io.WriteString(w, `{"id":101,"note":"canary-har-leak-9911"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	bin := buildTestBinary(t)
	harPath := filepath.Join(dir, "capture.har")
	traceA := filepath.Join(dir, "trace_a.jsonl")
	cfgPath := filepath.Join(dir, "tenantdiff.yaml")

	harJSON := `{
  "log": {
    "version": "1.2",
    "entries": [
      {
        "request": {
          "method": "GET",
          "url": "` + srv.URL + `/api/items/101?access_token=should-strip",
          "headers": [{"name": "Authorization", "value": "Bearer tok-a-har"}]
        },
        "response": {
          "status": 200,
          "headers": [{"name": "Content-Type", "value": "application/json"}],
          "content": {"mimeType": "application/json", "text": "{\"id\":101,\"note\":\"canary-har-leak-9911\"}"}
        }
      },
      {
        "request": {"method": "GET", "url": "` + srv.URL + `/assets/logo.png"},
        "response": {"status": 200, "content": {"mimeType": "image/png", "text": ""}}
      }
    ]
  }
}`
	if err := os.WriteFile(harPath, []byte(harJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte(`
schema_version: 1
target:
  base_url: `+srv.URL+`
actors:
  tenant_a:
    tenant: acme
    verify_url: /api/me
    auth: { env: { Authorization: { var: HAR_TOK_A, prefix: "Bearer " } } }
  tenant_b:
    tenant: globex
    verify_url: /api/me
    auth: { env: { Authorization: { var: HAR_TOK_B, prefix: "Bearer " } } }
canaries:
  tenant_a: ["canary-har-leak-9911"]
`), 0o600); err != nil {
		t.Fatal(err)
	}

	code, stdout, stderr := runBinary(t, bin, nil,
		"import-har", "--in", harPath, "--out", traceA, "--actor", "tenant_a", "--summary-json")
	if code != 0 || !strings.Contains(stdout, `"written":1`) {
		t.Fatalf("import-har failed code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	env := append(os.Environ(), "HAR_TOK_A=tok-a-har", "HAR_TOK_B=tok-b-har")
	code, stdout, stderr = runBinary(t, bin, env,
		"check", "--config", cfgPath, "--trace-a", traceA, "--strict", "--format", "json")
	if code != 1 || !strings.Contains(stdout, `"rule_id": "TD001"`) {
		t.Fatalf("expected exit 1 TD001 from HAR->check E2E, got code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestCLI_BaselineLifecycleAndSARIFMinSeverity(t *testing.T) {
	var vuln atomic.Bool
	vuln.Store(true)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/me":
			if r.Header.Get("Authorization") == "Bearer tok-a-base" {
				_, _ = io.WriteString(w, `{"id":1}`)
				return
			}
			_, _ = io.WriteString(w, `{"id":2}`)
		case "/api/docs/10":
			authHdr := r.Header.Get("Authorization")
			if authHdr == "Bearer tok-a-base" || (authHdr == "Bearer tok-b-base" && vuln.Load()) {
				_, _ = io.WriteString(w, `{"id":10,"note":"canary-base-secret-42"}`)
				return
			}
			w.WriteHeader(http.StatusForbidden)
		case "/api/docs/20":
			_, _ = io.WriteString(w, `{"id":20,"note":"globex-doc"}`)
		case "/api/weak/10":
			// Non-high-entropy shared-prose overlap without canary -> SUSPECTED finding.
			_, _ = io.WriteString(w, `{"id":10,"summary":"long shared narrative text from database without identifier"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	bin := buildTestBinary(t)
	traceA := filepath.Join(dir, "trace_a.jsonl")
	traceB := filepath.Join(dir, "trace_b.jsonl")
	cfgPath := filepath.Join(dir, "tenantdiff.yaml")
	reportVulnPath := filepath.Join(dir, "vuln_report.json")
	reportCleanPath := filepath.Join(dir, "clean_report.json")
	baselinePath := filepath.Join(dir, "tenantdiff.baseline.json")

	traceAData := `{"actor":"tenant_a","method":"GET","url":"` + srv.URL + `/api/docs/10","status":200,"res_body":{"id":10,"note":"canary-base-secret-42"}}` + "\n" +
		`{"actor":"tenant_a","method":"GET","url":"` + srv.URL + `/api/weak/10","status":200,"res_body":{"id":10,"summary":"long shared narrative text from database without identifier"}}` + "\n"
	traceBData := `{"actor":"tenant_b","method":"GET","url":"` + srv.URL + `/api/docs/20","status":200,"res_body":{"id":20,"note":"globex-doc"}}` + "\n"
	if err := os.WriteFile(traceA, []byte(traceAData), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(traceB, []byte(traceBData), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte(`
schema_version: 1
target: { base_url: `+srv.URL+` }
actors:
  tenant_a: { tenant: acme, verify_url: /api/me, auth: { env: { Authorization: { var: BASE_TOK_A, prefix: "Bearer " } } } }
  tenant_b: { tenant: globex, verify_url: /api/me, auth: { env: { Authorization: { var: BASE_TOK_B, prefix: "Bearer " } } } }
canaries:
  tenant_a: ["canary-base-secret-42"]
`), 0o600); err != nil {
		t.Fatal(err)
	}

	env := append(os.Environ(), "BASE_TOK_A=tok-a-base", "BASE_TOK_B=tok-b-base")
	// 1. Capture vulnerable JSON report (contains CONFIRMED + SUSPECTED).
	code, _, stderr := runBinary(t, bin, env,
		"check", "--config", cfgPath, "--trace-a", traceA, "--trace-b", traceB, "--format", "json", "--out", reportVulnPath)
	if code != 1 {
		t.Fatalf("expected exit 1 on vulnerable baseline source run, got %d stderr=%q", code, stderr)
	}

	// 2. Verify SARIF default --sarif-min-severity=confirmed omits SUSPECTED, while suspected keeps it.
	code, sarifConf, stderr := runBinary(t, bin, env,
		"check", "--config", cfgPath, "--trace-a", traceA, "--trace-b", traceB, "--format", "sarif")
	if code != 1 || strings.Contains(sarifConf, `"level": "warning"`) || !strings.Contains(sarifConf, `"level": "error"`) {
		t.Fatalf("expected default SARIF confirmed-only to drop warning, got code=%d stderr=%q sarif:\n%s", code, stderr, sarifConf)
	}
	code, sarifSusp, stderr := runBinary(t, bin, env,
		"check", "--config", cfgPath, "--trace-a", traceA, "--trace-b", traceB, "--format", "sarif", "--sarif-min-severity", "suspected")
	if code != 1 || !strings.Contains(sarifSusp, `"level": "warning"`) {
		t.Fatalf("expected --sarif-min-severity suspected to emit warning, got code=%d stderr=%q sarif:\n%s", code, stderr, sarifSusp)
	}

	// 3. baseline init -> check --baseline returns exit 0 (BASELINED).
	code, outInit, stderr := runBinary(t, bin, env,
		"baseline", "init", "--from", reportVulnPath, "--out", baselinePath, "--reason", "accepted during test fixture audit")
	if code != 0 || !strings.Contains(outInit, "1 entries written") {
		t.Fatalf("baseline init failed code=%d stdout=%q stderr=%q", code, outInit, stderr)
	}
	code, outCheckBase, stderr := runBinary(t, bin, env,
		"check", "--config", cfgPath, "--trace-a", traceA, "--trace-b", traceB, "--baseline", baselinePath)
	if code != 0 || !strings.Contains(outCheckBase, "BASELINED=1") {
		t.Fatalf("expected exit 0 BASELINED=1, got code=%d stdout=%q stderr=%q", code, outCheckBase, stderr)
	}

	// 4. Patch endpoint -> generate clean report -> verify detects stale (exit 1) -> prune clears stale.
	vuln.Store(false)
	code, _, stderr = runBinary(t, bin, env,
		"check", "--config", cfgPath, "--trace-a", traceA, "--trace-b", traceB, "--baseline", baselinePath, "--format", "json", "--out", reportCleanPath)
	if code != 0 {
		t.Fatalf("expected clean post-patch run exit 0, got %d stderr=%q", code, stderr)
	}
	code, outVerify, stderr := runBinary(t, bin, env,
		"baseline", "verify", "--baseline", baselinePath, "--from", reportCleanPath)
	if code != 1 || !strings.Contains(outVerify, "stale=1") {
		t.Fatalf("expected baseline verify exit 1 stale=1, got code=%d stdout=%q stderr=%q", code, outVerify, stderr)
	}
	code, outPrune, stderr := runBinary(t, bin, env,
		"baseline", "prune", "--baseline", baselinePath, "--from", reportCleanPath)
	if code != 0 || !strings.Contains(outPrune, "removed=1 remaining=0") {
		t.Fatalf("expected baseline prune removed=1 remaining=0, got code=%d stdout=%q stderr=%q", code, outPrune, stderr)
	}
}
