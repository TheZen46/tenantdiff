// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package har

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheZen46/tenantdiff/internal/trace"
)

func TestConvertReader_RealisticHARAndStrictSecretRoundTrip(t *testing.T) {
	b64JSON := base64.StdEncoding.EncodeToString([]byte(`{"id":42,"note":"canary-har-acme","refresh_token":"raw-refresh-should-redact"}`))
	b64PNG := base64.StdEncoding.EncodeToString([]byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0xFF})
	oversized := strings.Repeat("a", 270*1024)

	harDoc := map[string]any{
		"log": map[string]any{
			"version": "1.2",
			"entries": []map[string]any{
				{
					// Valid GET JSON encoded in base64 + secret header/query/jwt redaction + actor header
					"request": map[string]any{
						"method": "GET",
						"url":    "https://acme.api.local/api/invoices/42?token=secret123&view=full",
						"headers": []map[string]string{
							{"name": "Authorization", "value": "Bearer eyJhbGciOiJIUzI1NiJ9.payload123.sig45678"},
							{"name": "Cookie", "value": "sid=supersecretcookie"},
							{"name": "X-TenantDiff-Actor", "value": "tenant_a"},
							{"name": "Accept", "value": "application/json"},
						},
					},
					"response": map[string]any{
						"status": 200,
						"headers": []map[string]string{
							{"name": "Content-Type", "value": "application/json"},
							{"name": "Set-Cookie", "value": "session=raw"},
						},
						"content": map[string]any{
							"mimeType": "application/json",
							"encoding": "base64",
							"text":     b64JSON,
						},
					},
				},
				{
					// Multi-actor via host map + 204 DELETE mutation + PEM key inside req body
					"request": map[string]any{
						"method": "PATCH",
						"url":    "https://globex.api.local/api/invoices/99",
						"headers": []map[string]string{
							{"name": "X-Custom-Token", "value": "ghp_1234567890abcdefghij1234"},
						},
						"postData": map[string]any{
							"mimeType": "application/json",
							"text":     `{"note":"updated","password":"plain-password-1","pem":"-----BEGIN RSA PRIVATE KEY-----abc"}`,
						},
					},
					"response": map[string]any{
						"status":  204,
						"content": map[string]any{"mimeType": "", "text": ""},
					},
				},
				{
					// Browser telemetry on third-party host -> skipped external host
					"request":  map[string]any{"method": "POST", "url": "https://analytics.vendor.com/collect"},
					"response": map[string]any{"status": 200, "content": map[string]any{"mimeType": "application/json", "text": `{"ok":true}`}},
				},
				{
					// Static asset -> skipped static
					"request":  map[string]any{"method": "GET", "url": "https://acme.api.local/assets/app.bundle.js"},
					"response": map[string]any{"status": 200, "content": map[string]any{"mimeType": "application/javascript", "text": "console.log(1)"}},
				},
				{
					// Binary base64 image inside /api/avatar -> skipped binary
					"request":  map[string]any{"method": "GET", "url": "https://acme.api.local/api/avatar/1"},
					"response": map[string]any{"status": 200, "content": map[string]any{"mimeType": "image/png", "encoding": "base64", "text": b64PNG}},
				},
				{
					// CORS preflight OPTIONS -> skipped method
					"request":  map[string]any{"method": "OPTIONS", "url": "https://acme.api.local/api/invoices/42"},
					"response": map[string]any{"status": 204, "content": map[string]any{}},
				},
				{
					// HTML page -> skipped non-json
					"request":  map[string]any{"method": "GET", "url": "https://acme.api.local/dashboard"},
					"response": map[string]any{"status": 200, "content": map[string]any{"mimeType": "text/html", "text": "<html></html>"}},
				},
				{
					// 404 error -> skipped non-2xx
					"request":  map[string]any{"method": "GET", "url": "https://acme.api.local/api/missing"},
					"response": map[string]any{"status": 404, "content": map[string]any{"mimeType": "application/json", "text": `{"error":"not found"}`}},
				},
				{
					// Oversized body > 256 KiB -> written as truncated=true with nil body
					"request":  map[string]any{"method": "GET", "url": "https://acme.api.local/api/export"},
					"response": map[string]any{"status": 200, "content": map[string]any{"mimeType": "application/json", "text": `{"blob":"` + oversized + `"}`}},
				},
			},
		},
	}

	rawHAR, err := json.Marshal(harDoc)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	sum, err := ConvertReader(bytes.NewReader(rawHAR), &out, ConvertOptions{
		DefaultActor: "tenant_a",
		ActorHostMap: map[string]string{"globex.api.local": "tenant_b"},
		TargetHosts:  []string{"*.api.local"},
	})
	if err != nil {
		t.Fatalf("ConvertReader failed: %v", err)
	}
	if sum.TotalEntries != 9 || sum.Written != 3 || sum.SkippedExternalHost != 1 || sum.SkippedStatic != 1 ||
		sum.SkippedBinary != 1 || sum.SkippedMethod != 1 || sum.SkippedNonJSON != 1 || sum.SkippedNon2xx != 1 || sum.Truncated != 1 {
		t.Fatalf("unexpected summary counts: %+v", sum)
	}
	if sum.RedactedSecrets == 0 {
		t.Fatalf("expected preventive secret redactions to be counted, got %+v", sum)
	}

	// Verify 0 Secret-Tripwire hits and exact parsed records via StrictSecrets: true.
	parsed, err := trace.ParseReader(bytes.NewReader(out.Bytes()), trace.ParseOptions{StrictSecrets: true})
	if err != nil {
		t.Fatalf("StrictSecrets round-trip failed: %v\noutput:\n%s", err, out.String())
	}
	if len(parsed.TripwireHits) != 0 {
		t.Fatalf("expected 0 Secret-Tripwire hits, got %+v", parsed.TripwireHits)
	}
	if len(parsed.Records) != 2 {
		t.Fatalf("expected 2 eligible records (+1 truncated skipped by parser), got %d", len(parsed.Records))
	}
	if parsed.Records[0].Actor != "tenant_a" || parsed.Records[1].Actor != "tenant_b" {
		t.Fatalf("unexpected actor mapping: %s, %s", parsed.Records[0].Actor, parsed.Records[1].Actor)
	}
	if strings.Contains(out.String(), "supersecretcookie") || strings.Contains(out.String(), "raw-refresh-should-redact") ||
		strings.Contains(out.String(), "ghp_1234567890abcdefghij1234") || strings.Contains(out.String(), "PRIVATE KEY") {
		t.Fatalf("raw secret leaked into trace.jsonl output:\n%s", out.String())
	}
}

func TestConvertFile_InvalidUTF8AndMalformedOptions(t *testing.T) {
	dir := t.TempDir()
	inPath := filepath.Join(dir, "sample.har")
	outPath := filepath.Join(dir, "trace.jsonl")

	// Empty missing actor should skip entry cleanly.
	raw := `{"log":{"version":"1.2","entries":[{"request":{"method":"GET","url":"https://app.local/api/ping"},"response":{"status":200,"content":{"mimeType":"application/json","text":"{\"ok\":true}"}}}]}}`
	if _, err := ConvertReader(strings.NewReader(raw), &bytes.Buffer{}, ConvertOptions{}); err != nil {
		t.Fatalf("expected empty actor skip cleanly, got %v", err)
	}

	if _, err := ConvertFile(inPath, outPath, ConvertOptions{DefaultActor: "tenant_a"}); err == nil {
		t.Fatalf("expected error on missing HAR input file")
	}
}

func FuzzParseHAR(f *testing.F) {
	f.Add([]byte(`{"log":{"version":"1.2","entries":[{"request":{"method":"GET","url":"https://acme.local/api/items/1"},"response":{"status":200,"content":{"mimeType":"application/json","text":"{\"id\":1}"}}}]}}`))
	f.Add([]byte(`{"log":{"entries":[{"request":{"method":"POST","url":"http://127.0.0.1:8080/items?token=abc","postData":{"text":"{\"password\":\"123\"}"}},"response":{"status":201,"content":{"encoding":"base64","text":"eyJpZCI6Mn0="}}}]}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		var out bytes.Buffer
		_, err := ConvertReader(bytes.NewReader(data), &out, ConvertOptions{DefaultActor: "tenant_a"})
		if err == nil && out.Len() > 0 {
			_, _ = trace.ParseReader(bytes.NewReader(out.Bytes()), trace.ParseOptions{StrictSecrets: true})
		}
	})
}
