// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package har

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/TheZen46/tenantdiff/internal/trace"
)

const maxHARInputBytes = 256 * 1024 * 1024

// ConvertFile reads a HAR 1.2 file at inPath and writes a redacted trace.jsonl v1.0 file at outPath (0600).
func ConvertFile(inPath, outPath string, opts ConvertOptions) (Summary, error) {
	inF, err := os.Open(inPath)
	if err != nil {
		return Summary{}, fmt.Errorf("open har %q: %w", inPath, err)
	}
	defer inF.Close()

	outF, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return Summary{}, fmt.Errorf("create trace %q: %w", outPath, err)
	}
	sum, convErr := ConvertReader(inF, outF, opts)
	closeErr := outF.Close()
	if convErr != nil {
		return sum, convErr
	}
	if closeErr != nil {
		return sum, fmt.Errorf("close trace %q: %w", outPath, closeErr)
	}
	return sum, nil
}

// ConvertReader decodes a HAR 1.2 JSON stream from r and writes redacted trace.jsonl v1.0 lines to w.
func ConvertReader(r io.Reader, w io.Writer, opts ConvertOptions) (Summary, error) {
	if r == nil || w == nil {
		return Summary{}, errors.New("reader and writer are required")
	}
	cfg := opts.normalized()
	if cfg.DefaultActor != "" && !trace.IsValidActor(cfg.DefaultActor) {
		return Summary{}, fmt.Errorf("invalid default actor %q", cfg.DefaultActor)
	}
	for host, actor := range cfg.ActorHostMap {
		if strings.TrimSpace(host) == "" || !trace.IsValidActor(actor) {
			return Summary{}, fmt.Errorf("invalid actor host mapping %q=%q", host, actor)
		}
	}

	raw, err := io.ReadAll(io.LimitReader(r, maxHARInputBytes+1))
	if err != nil {
		return Summary{}, fmt.Errorf("read har: %w", err)
	}
	if len(raw) > maxHARInputBytes {
		return Summary{}, fmt.Errorf("har archive exceeds max size %d bytes", maxHARInputBytes)
	}
	var arch Archive
	if err := json.Unmarshal(raw, &arch); err != nil {
		return Summary{}, fmt.Errorf("decode har json: %w", err)
	}

	var sum Summary
	seq := 0
	for _, entry := range arch.Log.Entries {
		sum.TotalEntries++
		wire, ok := convertEntry(entry, cfg, &sum)
		if !ok {
			continue
		}
		seq++
		s := seq
		wire.Seq = &s
		line, err := json.Marshal(wire)
		if err != nil {
			continue
		}
		if len(line)+1 > trace.MaxLineBytes {
			wire.ReqBody, wire.ResBody, wire.Truncated = nil, nil, true
			sum.Truncated++
			if line, err = json.Marshal(wire); err != nil {
				continue
			}
		}
		if _, err := w.Write(append(line, '\n')); err != nil {
			return sum, fmt.Errorf("write trace line: %w", err)
		}
		sum.Written++
	}
	return sum, nil
}

func convertEntry(entry Entry, opts ConvertOptions, sum *Summary) (trace.WireRecord, bool) {
	method := strings.ToUpper(strings.TrimSpace(entry.Request.Method))
	if method == "OPTIONS" || method == "CONNECT" || method == "TRACE" || !trace.IsAllowedMethod(method) {
		sum.SkippedMethod++
		return trace.WireRecord{}, false
	}
	if !opts.IncludeNon2xx && (entry.Response.Status < 200 || entry.Response.Status > 299) {
		sum.SkippedNon2xx++
		return trace.WireRecord{}, false
	}

	explicitHost := headerLookup(entry.Request.Headers, "Host")
	parsed, err := trace.ParseRawURL(entry.Request.URL, explicitHost, "")
	if err != nil {
		sum.SkippedExternalHost++
		return trace.WireRecord{}, false
	}
	if !matchesTargetHosts(parsed.Host, opts.TargetHosts) {
		sum.SkippedExternalHost++
		return trace.WireRecord{}, false
	}
	if trace.IsAuthOrStaticNoise(parsed.NormalizedPathNoTrailing) {
		sum.SkippedStatic++
		return trace.WireRecord{}, false
	}

	actor := resolveActor(entry.Request.Headers, parsed.Host, opts)
	if !trace.IsValidActor(actor) {
		sum.SkippedNoActor++
		return trace.WireRecord{}, false
	}

	reqHeaders, reqRedacted := sanitizeHeaders(entry.Request.Headers, opts.ActorHeader)
	resHeaders, resRedacted := sanitizeHeaders(entry.Response.Headers, "")
	sum.RedactedSecrets += reqRedacted + resRedacted

	resMime := resolveContentType(entry.Response.Content.MimeType, resHeaders)
	if isBinaryMime(resMime) {
		sum.SkippedBinary++
		return trace.WireRecord{}, false
	}
	rawResBytes, binaryDecode := decodeHARContent(entry.Response.Content, resMime)
	if binaryDecode {
		sum.SkippedBinary++
		return trace.WireRecord{}, false
	}

	mutationEmptyOK := (method == "PUT" || method == "PATCH" || method == "DELETE") &&
		(entry.Response.Status == 200 || entry.Response.Status == 201 || entry.Response.Status == 204)
	if entry.Response.Status != 204 && !mutationEmptyOK {
		if resMime != "" && !trace.IsJSONContentType(resMime) {
			sum.SkippedNonJSON++
			return trace.WireRecord{}, false
		}
		trimmedRes := bytes.TrimSpace(rawResBytes)
		if len(trimmedRes) > 0 && len(trimmedRes) <= opts.MaxBodyBytes && !json.Valid(trimmedRes) {
			sum.SkippedNonJSON++
			return trace.WireRecord{}, false
		}
	}

	cleanURL, urlChanged := trace.RedactRawURL(entry.Request.URL)
	if urlChanged {
		sum.RedactedSecrets++
	}

	var reqRaw []byte
	if entry.Request.PostData != nil && entry.Request.PostData.Text != "" {
		reqRaw = []byte(entry.Request.PostData.Text)
	}
	reqBody, reqTrunc, reqBodyRed := sanitizeHARBody(reqRaw, opts.MaxBodyBytes)
	resBody, resTrunc, resBodyRed := sanitizeHARBody(rawResBytes, opts.MaxBodyBytes)
	sum.RedactedSecrets += reqBodyRed + resBodyRed

	truncated := reqTrunc || resTrunc
	if truncated {
		reqBody, resBody = nil, nil
		sum.Truncated++
	}

	schemaV := trace.SupportedSchemaV
	return trace.WireRecord{
		Actor:      actor,
		Method:     method,
		URL:        cleanURL,
		Status:     entry.Response.Status,
		ReqBody:    reqBody,
		ResBody:    resBody,
		Host:       parsed.Host,
		ReqHeaders: reqHeaders,
		ResHeaders: resHeaders,
		Truncated:  truncated,
		SchemaV:    &schemaV,
	}, true
}

func resolveActor(headers []Header, reqHost string, opts ConvertOptions) string {
	if v := headerLookup(headers, opts.ActorHeader); v != "" {
		return v
	}
	if len(opts.ActorHostMap) > 0 {
		lh := strings.ToLower(strings.TrimSpace(reqHost))
		if a, ok := opts.ActorHostMap[lh]; ok {
			return a
		}
		hn := hostWithoutPort(lh)
		if a, ok := opts.ActorHostMap[hn]; ok {
			return a
		}
	}
	return strings.TrimSpace(opts.DefaultActor)
}

func matchesTargetHosts(reqHost string, allow []string) bool {
	if len(allow) == 0 {
		return true
	}
	lh := strings.ToLower(strings.TrimSpace(reqHost))
	lhNoPort := hostWithoutPort(lh)
	for _, pat := range allow {
		lp := strings.ToLower(strings.TrimSpace(pat))
		if lp == "" {
			continue
		}
		if strings.HasPrefix(lp, "*.") {
			suffix := lp[1:] // ".example.com"
			if strings.HasSuffix(lhNoPort, suffix) && len(lhNoPort) > len(suffix) {
				return true
			}
			continue
		}
		if strings.Contains(lp, ":") {
			if lh == lp {
				return true
			}
		} else if lhNoPort == lp {
			return true
		}
	}
	return false
}

func hostWithoutPort(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return strings.Trim(hostport, "[]")
}

func headerLookup(headers []Header, name string) string {
	for _, h := range headers {
		if strings.EqualFold(strings.TrimSpace(h.Name), name) {
			return strings.TrimSpace(h.Value)
		}
	}
	return ""
}

func sanitizeHeaders(headers []Header, excludeKey string) (map[string]string, int) {
	if len(headers) == 0 {
		return nil, 0
	}
	raw := make(map[string]string, len(headers))
	for _, h := range headers {
		k := strings.TrimSpace(h.Name)
		if k == "" || strings.HasPrefix(k, ":") || (excludeKey != "" && strings.EqualFold(k, excludeKey)) {
			continue
		}
		v := h.Value
		if len(v) > trace.MaxHeaderValueBytes {
			v = v[:trace.MaxHeaderValueBytes]
		}
		raw[k] = v
		if len(raw) >= trace.MaxHeadersCount {
			break
		}
	}
	clean, stripped := trace.RedactHeaders(raw)
	return clean, len(stripped)
}

func resolveContentType(mime string, headers map[string]string) string {
	if strings.TrimSpace(mime) != "" {
		return strings.TrimSpace(mime)
	}
	return strings.TrimSpace(headers["content-type"])
}

func isBinaryMime(mime string) bool {
	mt := strings.ToLower(strings.TrimSpace(strings.Split(mime, ";")[0]))
	if mt == "" {
		return false
	}
	if trace.IsJSONContentType(mt) || strings.HasPrefix(mt, "text/") || mt == "application/x-www-form-urlencoded" || mt == "application/xml" {
		return false
	}
	for _, pfx := range []string{"image/", "font/", "audio/", "video/"} {
		if strings.HasPrefix(mt, pfx) {
			return true
		}
	}
	switch mt {
	case "application/octet-stream", "application/pdf", "application/zip", "application/wasm", "application/grpc":
		return true
	}
	return false
}

func decodeHARContent(c Content, mime string) ([]byte, bool) {
	if c.Text == "" {
		return nil, false
	}
	if strings.EqualFold(strings.TrimSpace(c.Encoding), "base64") {
		decoded, err := base64.StdEncoding.DecodeString(c.Text)
		if err != nil {
			decoded, err = base64.RawStdEncoding.DecodeString(c.Text)
			if err != nil {
				return nil, true
			}
		}
		if !utf8.Valid(decoded) && !trace.IsJSONContentType(mime) {
			return nil, true
		}
		if !utf8.Valid(decoded) {
			return nil, true
		}
		return decoded, false
	}
	if !utf8.ValidString(c.Text) {
		return nil, true
	}
	return []byte(c.Text), false
}

func sanitizeHARBody(raw []byte, maxBytes int) (json.RawMessage, bool, int) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, false, 0
	}
	if len(trimmed) > maxBytes {
		return nil, true, 0
	}
	if !utf8.Valid(trimmed) {
		return nil, false, 0
	}
	if json.Valid(trimmed) {
		redacted, changed, err := trace.RedactJSONBody(trimmed)
		if err == nil {
			cand := bytes.TrimSpace(trimmed)
			redCnt := 0
			if changed {
				cand = bytes.TrimSpace(redacted)
				redCnt = 1
			}
			if len(cand) > maxBytes {
				return nil, true, redCnt
			}
			return json.RawMessage(bytes.Clone(cand)), false, redCnt
		}
	}
	text := string(trimmed)
	redCnt := 0
	if _, matched := trace.MatchSecretPattern(text); matched {
		text = trace.RedactedSentinel
		redCnt = 1
	}
	encoded, err := json.Marshal(text)
	if err != nil {
		return nil, false, redCnt
	}
	if len(encoded) > maxBytes {
		return nil, true, redCnt
	}
	return json.RawMessage(encoded), false, redCnt
}
