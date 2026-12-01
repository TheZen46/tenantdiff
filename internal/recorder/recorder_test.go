// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package recorder

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheZen46/tenantdiff/internal/trace"
)

func startTestRecorder(t *testing.T, opts Options) (*Recorder, string) {
	t.Helper()
	rec, err := New(opts)
	if err != nil {
		t.Fatalf("recorder.New failed: %v", err)
	}
	addr, err := rec.Start()
	if err != nil {
		_ = rec.Close(context.Background())
		t.Fatalf("recorder.Start failed: %v", err)
	}
	return rec, "http://" + addr
}

func closeTestRecorder(t *testing.T, rec *Recorder) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := rec.Close(ctx); err != nil {
		t.Fatalf("recorder.Close failed: %v", err)
	}
}

func TestRecorder_RoundTripStrictSecretsAndRedaction(t *testing.T) {
	secretJWT := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	secretAWS := "AKIAIOSFODNN7EXAMPLE"
	secretGH := "ghp_1234567890abcdefghij1234567890"
	secretStripe := "sk_live_51H1234567890abcdef"
	secretPass := "SuperSecretPassphrase99!"
	secretCookie := "session=raw-session-token-xyz"
	secretSetCookie := "sid=fresh-cookie-xyz; HttpOnly"

	var upstreamAuth, upstreamCookie, upstreamAPIKey, upstreamActorHeader, upstreamQuery string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamAuth = r.Header.Get("Authorization")
		upstreamCookie = r.Header.Get("Cookie")
		upstreamAPIKey = r.Header.Get("X-API-Key")
		upstreamActorHeader = r.Header.Get(ActorHeader)
		upstreamQuery = r.URL.RawQuery

		body, _ := io.ReadAll(r.Body)
		if !bytes.Contains(body, []byte(secretPass)) || !bytes.Contains(body, []byte(secretGH)) {
			t.Errorf("upstream did not receive unmodified request body: %s", string(body))
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", secretSetCookie)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, fmt.Sprintf(`{"id":1,"refresh_token":"rt-raw-999","stripe":%q,"owner":"acme"}`, secretStripe))
	}))
	defer upstream.Close()

	tracePath := filepath.Join(t.TempDir(), "trace.jsonl")
	rec, baseURL := startTestRecorder(t, Options{
		UpstreamURL:  upstream.URL,
		DefaultActor: "tenant_a",
		OutputPath:   tracePath,
	})

	reqBody := fmt.Sprintf(`{"password":%q,"gh":%q,"title":"invoice-alpha"}`, secretPass, secretGH)
	req, err := http.NewRequest(http.MethodPost, baseURL+"/api/v1/items?access_token="+secretAWS+"&note="+secretStripe+"&page=2", strings.NewReader(reqBody))
	if err != nil {
		t.Fatalf("NewRequest failed: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+secretJWT)
	req.Header.Set("Cookie", secretCookie)
	req.Header.Set("X-API-Key", "supersecret-api-key")
	req.Header.Set(ActorHeader, "tenant_override")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Tenant-Slug", "acme")

	client := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do failed: %v", err)
	}
	clientResBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Set-Cookie") != secretSetCookie {
		t.Fatalf("expected unmodified upstream response, status=%d set-cookie=%q", resp.StatusCode, resp.Header.Get("Set-Cookie"))
	}
	if !bytes.Contains(clientResBytes, []byte(secretStripe)) {
		t.Fatalf("expected client to receive unmodified response body, got %s", string(clientResBytes))
	}

	closeTestRecorder(t, rec)

	// Upstream MUST have received all original secrets and MUST NOT receive X-TenantDiff-Actor.
	if upstreamAuth != "Bearer "+secretJWT || upstreamCookie != secretCookie || upstreamAPIKey != "supersecret-api-key" {
		t.Fatalf("upstream did not receive intact auth headers: auth=%q cookie=%q key=%q", upstreamAuth, upstreamCookie, upstreamAPIKey)
	}
	if upstreamActorHeader != "" {
		t.Fatalf("expected %s stripped before upstream, got %q", ActorHeader, upstreamActorHeader)
	}
	if !strings.Contains(upstreamQuery, secretAWS) {
		t.Fatalf("expected upstream query intact, got %q", upstreamQuery)
	}

	// Disk trace.jsonl MUST contain ZERO raw secret values.
	diskBytes, err := os.ReadFile(tracePath)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	for _, s := range []string{secretJWT, secretAWS, secretGH, secretStripe, secretPass, secretCookie, secretSetCookie, "supersecret-api-key", "rt-raw-999"} {
		if bytes.Contains(diskBytes, []byte(s)) {
			t.Fatalf("raw secret %q leaked into trace.jsonl: %s", s, string(diskBytes))
		}
	}

	// StrictSecrets round-trip MUST pass with 0 TripwireHits.
	parsed, err := trace.ParseFile(tracePath, trace.ParseOptions{StrictSecrets: true})
	if err != nil {
		t.Fatalf("trace.ParseFile StrictSecrets failed: %v", err)
	}
	if len(parsed.TripwireHits) != 0 {
		t.Fatalf("expected 0 TripwireHits, got %+v", parsed.TripwireHits)
	}
	if len(parsed.Records) != 1 {
		t.Fatalf("expected 1 eligible record, got %d", len(parsed.Records))
	}
	r := parsed.Records[0]
	if r.Actor != "tenant_override" {
		t.Fatalf("expected actor tenant_override, got %q", r.Actor)
	}
	if r.URL.RawQuery != "note=[REDACTED]&page=2" {
		t.Fatalf("expected redacted query with page=2 preserved, got %q", r.URL.RawQuery)
	}
	if r.ReqHeaders["x-tenant-slug"] != "acme" {
		t.Fatalf("expected functional header preserved, got %+v", r.ReqHeaders)
	}
}

func TestRecorder_HostVirtualHostPreservationAndRewrite(t *testing.T) {
	var seenHost string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenHost = r.Host
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	// Case 1: Default preserves incoming virtual Host both upstream and in trace.jsonl.
	tracePath := filepath.Join(t.TempDir(), "vhost.jsonl")
	rec, baseURL := startTestRecorder(t, Options{
		UpstreamURL:  upstream.URL,
		DefaultActor: "tenant_a",
		OutputPath:   tracePath,
	})
	req, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/profile", nil)
	req.Host = "acme.app.local:8080"
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		t.Fatalf("Do failed: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	closeTestRecorder(t, rec)

	if seenHost != "acme.app.local:8080" {
		t.Fatalf("expected upstream Host acme.app.local:8080, got %q", seenHost)
	}
	parsed, err := trace.ParseFile(tracePath, trace.ParseOptions{StrictSecrets: true})
	if err != nil || len(parsed.Records) != 1 {
		t.Fatalf("ParseFile failed: err=%v recs=%d", err, len(parsed.Records))
	}
	if parsed.Records[0].URL.Host != "acme.app.local:8080" {
		t.Fatalf("expected recorded Host acme.app.local:8080, got %q", parsed.Records[0].URL.Host)
	}

	// Case 2: RewriteHost=true sends upstream's host header.
	tracePath2 := filepath.Join(t.TempDir(), "rewrite.jsonl")
	rec2, baseURL2 := startTestRecorder(t, Options{
		UpstreamURL:  upstream.URL,
		DefaultActor: "tenant_a",
		RewriteHost:  true,
		OutputPath:   tracePath2,
	})
	req2, _ := http.NewRequest(http.MethodGet, baseURL2+"/api/v1/profile", nil)
	req2.Host = "acme.app.local:8080"
	resp2, err := (&http.Client{}).Do(req2)
	if err != nil {
		t.Fatalf("Do failed: %v", err)
	}
	_, _ = io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	closeTestRecorder(t, rec2)

	expectedUpstreamHost := strings.TrimPrefix(upstream.URL, "http://")
	if seenHost != expectedUpstreamHost {
		t.Fatalf("expected rewritten Host %q, got %q", expectedUpstreamHost, seenHost)
	}
}

func TestRecorder_GzipTransparentPassthroughAndDecompression(t *testing.T) {
	smallJSON := `{"invoice_id":42,"owner":"acme"}`
	largeJSON := `{"blob":"` + strings.Repeat("a", trace.MaxBodyBytes+50*1024) + `"}`

	gzipBytes := func(s string) []byte {
		var b bytes.Buffer
		gw := gzip.NewWriter(&b)
		_, _ = gw.Write([]byte(s))
		_ = gw.Close()
		return b.Bytes()
	}

	var seenAcceptEncodings []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAcceptEncodings = append(seenAcceptEncodings, r.Header.Get("Accept-Encoding"))
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		if strings.Contains(r.URL.Path, "large") {
			_, _ = w.Write(gzipBytes(largeJSON))
			return
		}
		_, _ = w.Write(gzipBytes(smallJSON))
	}))
	defer upstream.Close()

	tracePath := filepath.Join(t.TempDir(), "gzip.jsonl")
	rec, baseURL := startTestRecorder(t, Options{
		UpstreamURL:  upstream.URL,
		DefaultActor: "tenant_a",
		OutputPath:   tracePath,
	})

	client := &http.Client{Transport: &http.Transport{DisableCompression: true}}

	// Small gzipped JSON with br/zstd in Accept-Encoding: recorder strips br/zstd before upstream.
	req1, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/invoices/42", nil)
	req1.Header.Set("Accept-Encoding", "gzip, deflate, br, zstd")
	resp1, err := client.Do(req1)
	if err != nil {
		t.Fatalf("GET small gzip failed: %v", err)
	}
	rawGzip1, _ := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	if resp1.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected Content-Encoding: gzip preserved to client, got %q", resp1.Header.Get("Content-Encoding"))
	}
	gzr1, err := gzip.NewReader(bytes.NewReader(rawGzip1))
	if err != nil {
		t.Fatalf("client did not receive valid gzip body: %v", err)
	}
	clientPlain1, _ := io.ReadAll(gzr1)
	_ = gzr1.Close()
	if string(clientPlain1) != smallJSON {
		t.Fatalf("client decompressed mismatch: %s", string(clientPlain1))
	}

	// Large gzipped JSON (>256 KiB uncompressed) + br/zstd-only Accept-Encoding -> normalized to "gzip, identity".
	req2, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/large", nil)
	req2.Header.Set("Accept-Encoding", "br, zstd")
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("GET large gzip failed: %v", err)
	}
	rawGzip2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	gzr2, err := gzip.NewReader(bytes.NewReader(rawGzip2))
	if err != nil {
		t.Fatalf("client large gzip invalid: %v", err)
	}
	clientPlain2, _ := io.ReadAll(gzr2)
	_ = gzr2.Close()
	if string(clientPlain2) != largeJSON {
		t.Fatalf("client large gzip size mismatch: got %d want %d", len(clientPlain2), len(largeJSON))
	}

	closeTestRecorder(t, rec)

	if len(seenAcceptEncodings) != 2 || seenAcceptEncodings[0] != "gzip" || seenAcceptEncodings[1] != "gzip, identity" {
		t.Fatalf("unexpected upstream Accept-Encoding headers: %+v", seenAcceptEncodings)
	}

	parsed, err := trace.ParseFile(tracePath, trace.ParseOptions{StrictSecrets: true})
	if err != nil {
		t.Fatalf("ParseFile StrictSecrets failed: %v", err)
	}
	if len(parsed.TripwireHits) != 0 {
		t.Fatalf("expected 0 TripwireHits, got %+v", parsed.TripwireHits)
	}
	if len(parsed.Records) != 1 || len(parsed.Records[0].ResLeaves) != 2 {
		t.Fatalf("expected 1 eligible decompressed record with 2 leaves, got recs=%+v", parsed.Records)
	}
	if len(parsed.Skipped) != 1 || parsed.Skipped[0].Reason != trace.SkipReasonBodyTruncated {
		t.Fatalf("expected 1 body-truncated skip, got %+v", parsed.Skipped)
	}
}

func TestRecorder_LargeBodyForwardingIntactAndTruncationCap(t *testing.T) {
	bigReq := `{"req_blob":"` + strings.Repeat("R", 400*1024) + `"}`
	bigRes := `{"res_blob":"` + strings.Repeat("S", 400*1024) + `"}`
	wantReqSum := sha256.Sum256([]byte(bigReq))
	wantResSum := sha256.Sum256([]byte(bigRes))
	var gotReqSum [32]byte

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotReqSum = sha256.Sum256(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, bigRes)
	}))
	defer upstream.Close()

	tracePath := filepath.Join(t.TempDir(), "large.jsonl")
	rec, baseURL := startTestRecorder(t, Options{
		UpstreamURL:  upstream.URL,
		DefaultActor: "tenant_a",
		OutputPath:   tracePath,
	})

	resp, err := (&http.Client{}).Post(baseURL+"/api/v1/bulk", "application/json", strings.NewReader(bigReq))
	if err != nil {
		t.Fatalf("POST large failed: %v", err)
	}
	resBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	closeTestRecorder(t, rec)

	if gotReqSum != wantReqSum {
		t.Fatalf("upstream request SHA-256 mismatch")
	}
	if sha256.Sum256(resBytes) != wantResSum {
		t.Fatalf("client response SHA-256 mismatch")
	}
	if st := rec.Stats(); st.Truncated != 1 || st.Recorded != 1 {
		t.Fatalf("expected Recorded=1 Truncated=1, got %+v", st)
	}
	info, err := os.Stat(tracePath)
	if err != nil || info.Size() > 4096 {
		t.Fatalf("expected tiny truncated JSONL line (<4KiB), size=%d err=%v", info.Size(), err)
	}

	parsed, err := trace.ParseFile(tracePath, trace.ParseOptions{StrictSecrets: true})
	if err != nil || len(parsed.TripwireHits) != 0 {
		t.Fatalf("ParseFile failed: err=%v hits=%+v", err, parsed.TripwireHits)
	}
	if len(parsed.Skipped) != 1 || parsed.Skipped[0].Reason != trace.SkipReasonBodyTruncated {
		t.Fatalf("expected SkipReasonBodyTruncated, got %+v", parsed.Skipped)
	}
}

func TestRecorder_Mutations204AndNonJSONRoundTrip(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/items/7":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/items/7":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "OK")
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/items/7":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":7,"state":"active"}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/export":
			w.Header().Set("Content-Type", "text/csv")
			_, _ = io.WriteString(w, "a,b\n1,2")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	tracePath := filepath.Join(t.TempDir(), "mutations.jsonl")
	rec, baseURL := startTestRecorder(t, Options{
		UpstreamURL:  upstream.URL,
		DefaultActor: "tenant_a",
		OutputPath:   tracePath,
	})
	client := &http.Client{}
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodDelete, "/api/v1/items/7", ""},
		{http.MethodPut, "/api/v1/items/7", `{"name":"updated"}`},
		{http.MethodPatch, "/api/v1/items/7", `{"state":"active"}`},
		{http.MethodGet, "/api/v1/export", ""},
	} {
		req, _ := http.NewRequest(tc.method, baseURL+tc.path, strings.NewReader(tc.body))
		if tc.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", tc.method, tc.path, err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
	}
	closeTestRecorder(t, rec)

	parsed, err := trace.ParseFile(tracePath, trace.ParseOptions{StrictSecrets: true})
	if err != nil || len(parsed.TripwireHits) != 0 {
		t.Fatalf("ParseFile failed: err=%v hits=%+v", err, parsed.TripwireHits)
	}
	if len(parsed.Records) != 3 {
		t.Fatalf("expected 3 eligible mutation records (DELETE 204, PUT text/plain, PATCH JSON), got %d", len(parsed.Records))
	}
	if len(parsed.Skipped) != 1 || parsed.Skipped[0].Reason != trace.SkipReasonNonJSONPayload {
		t.Fatalf("expected 1 GET text/csv skip, got %+v", parsed.Skipped)
	}
}

func TestRecorder_ConcurrencyRaceAndOrdering(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		case http.MethodPost:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"created":true}`)
		default:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			var b bytes.Buffer
			gw := gzip.NewWriter(&b)
			_, _ = gw.Write([]byte(`{"ok":true}`))
			_ = gw.Close()
			_, _ = w.Write(b.Bytes())
		}
	}))
	defer upstream.Close()

	tracePath := filepath.Join(t.TempDir(), "concurrent.jsonl")
	rec, baseURL := startTestRecorder(t, Options{
		UpstreamURL:  upstream.URL,
		DefaultActor: "tenant_a",
		OutputPath:   tracePath,
	})

	client := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	const workers = 20
	const iters = 5
	var wg sync.WaitGroup
	for g := 0; g < workers; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				var req *http.Request
				switch i % 3 {
				case 0:
					req, _ = http.NewRequest(http.MethodGet, fmt.Sprintf("%s/api/v1/items/%d", baseURL, id*10+i), nil)
				case 1:
					req, _ = http.NewRequest(http.MethodPost, baseURL+"/api/v1/items", strings.NewReader(`{"password":"secret"}`))
					req.Header.Set("Content-Type", "application/json")
					req.Header.Set("Authorization", "Bearer tok")
				default:
					req, _ = http.NewRequest(http.MethodDelete, fmt.Sprintf("%s/api/v1/items/%d", baseURL, i), nil)
				}
				resp, err := client.Do(req)
				if err != nil {
					t.Errorf("concurrent request failed: %v", err)
					return
				}
				_, _ = io.ReadAll(resp.Body)
				_ = resp.Body.Close()
			}
		}(g)
	}
	wg.Wait()
	client.CloseIdleConnections()
	closeTestRecorder(t, rec)

	parsed, err := trace.ParseFile(tracePath, trace.ParseOptions{StrictSecrets: true})
	if err != nil || len(parsed.TripwireHits) != 0 {
		t.Fatalf("ParseFile failed: err=%v hits=%+v", err, parsed.TripwireHits)
	}
	if parsed.TotalLines != workers*iters || len(parsed.Records) != workers*iters {
		t.Fatalf("expected %d records, got total=%d records=%d", workers*iters, parsed.TotalLines, len(parsed.Records))
	}
	seqs := make(map[int]bool, len(parsed.Records))
	for _, r := range parsed.Records {
		if r.Seq < 1 || r.Seq > workers*iters || seqs[r.Seq] {
			t.Fatalf("invalid or duplicate seq %d", r.Seq)
		}
		seqs[r.Seq] = true
	}
}

func TestRecorder_LoopbackGuardNoiseAndSSEFiltering(t *testing.T) {
	var buf bytes.Buffer
	for _, bad := range []Options{
		{UpstreamURL: "http://127.0.0.1:8080", ListenAddr: "0.0.0.0:0", Output: &buf},
		{UpstreamURL: "http://127.0.0.1:8080", ListenAddr: ":8080", Output: &buf},
		{UpstreamURL: "http://user:pass@127.0.0.1:8080", Output: &buf},
	} {
		if _, err := New(bad); err == nil {
			t.Fatalf("expected New to reject %+v", bad)
		}
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/events":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: ping\n\n")
		case "/missing":
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"nope"}`)
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ok":true}`)
		}
	}))
	defer upstream.Close()

	rec, baseURL := startTestRecorder(t, Options{
		UpstreamURL:  upstream.URL,
		DefaultActor: "tenant_a",
		Output:       &buf,
	})
	client := &http.Client{}
	for _, tc := range []struct{ method, path string }{
		{http.MethodOptions, "/api/v1/items"},
		{http.MethodPost, "/login"},
		{http.MethodGet, "/assets/app.js"},
		{http.MethodGet, "/missing"},
		{http.MethodGet, "/events"},
	} {
		req, _ := http.NewRequest(tc.method, baseURL+tc.path, nil)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", tc.method, tc.path, err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
	}
	closeTestRecorder(t, rec)

	if buf.Len() != 0 {
		t.Fatalf("expected empty trace output for filtered noise/404/SSE, got %s", buf.String())
	}
	st := rec.Stats()
	if st.Recorded != 0 || st.SkippedNoise != 3 || st.SkippedNon2xx != 1 || st.SkippedStreaming != 1 {
		t.Fatalf("unexpected stats breakdown: %+v", st)
	}
}
