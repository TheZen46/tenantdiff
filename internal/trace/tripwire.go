// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package trace

import (
	"bytes"
	"encoding/json"
	"regexp"
	"sort"
	"strings"
)

// RedactedSentinel replaces stripped secret values when sanitizing traces.
const RedactedSentinel = "[REDACTED]"

const redactedSentinel = RedactedSentinel

var bannedHeaders = map[string]struct{}{
	"authorization":        {},
	"proxy-authorization":  {},
	"cookie":               {},
	"set-cookie":           {},
	"set-cookie2":          {},
	"x-api-key":            {},
	"api-key":              {},
	"x-auth-token":         {},
	"x-access-token":       {},
	"x-session-token":      {},
	"x-csrf-token":         {},
	"x-xsrf-token":         {},
	"csrf-token":           {},
	"x-amz-security-token": {},
	"x-amz-signature":      {},
	"dpop":                 {},
}

var bannedQueryKeys = map[string]struct{}{
	"token":                {},
	"access_token":         {},
	"id_token":             {},
	"refresh_token":        {},
	"api_key":              {},
	"apikey":               {},
	"auth":                 {},
	"secret":               {},
	"password":             {},
	"passwd":               {},
	"jwt":                  {},
	"session_id":           {},
	"sid":                  {},
	"signature":            {},
	"x-amz-signature":      {},
	"x-amz-credential":     {},
	"x-amz-security-token": {},
}

// Banned JSON keys inside request bodies (plus recorder scrubbing).
var bannedBodyKeys = map[string]struct{}{
	"password":      {},
	"passwd":        {},
	"secret":        {},
	"access_token":  {},
	"refresh_token": {},
	"id_token":      {},
	"client_secret": {},
	"private_key":   {},
	"csrf_token":    {},
}

var secretValuePatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{name: "jwt", re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)},
	{name: "pem_private_key", re: regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)},
	{name: "aws_access_key", re: regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{name: "github_token", re: regexp.MustCompile(`\b(?:ghp|gho)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b`)},
	{name: "stripe_key", re: regexp.MustCompile(`\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b`)},
	{name: "slack_token", re: regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)},
}

// IsBannedHeader reports whether headerName is prohibited on disk in trace.jsonl.
func IsBannedHeader(headerName string) bool {
	_, ok := bannedHeaders[strings.ToLower(strings.TrimSpace(headerName))]
	return ok
}

// IsBannedQueryKey reports whether queryKey is prohibited on disk in trace.jsonl.
func IsBannedQueryKey(queryKey string) bool {
	_, ok := bannedQueryKeys[strings.ToLower(strings.TrimSpace(queryKey))]
	return ok
}

// IsBannedBodyKey reports whether jsonKey requires redaction in request/recorded bodies.
func IsBannedBodyKey(jsonKey string) bool {
	_, ok := bannedBodyKeys[strings.ToLower(strings.TrimSpace(jsonKey))]
	return ok
}

// MatchSecretPattern returns the secret pattern name if val matches a known credential format.
func MatchSecretPattern(val string) (string, bool) {
	if val == "" || val == redactedSentinel {
		return "", false
	}
	for _, p := range secretValuePatterns {
		if p.re.MatchString(val) {
			return p.name, true
		}
	}
	return "", false
}

// RedactHeaders returns a copy of headers with banned headers stripped (keys lowercased).
// Useful for both Secret-Tripwire and Slice 2 recorder.
func RedactHeaders(headers map[string]string) (map[string]string, []string) {
	if len(headers) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(headers))
	var stripped []string
	for k, v := range headers {
		lk := strings.ToLower(strings.TrimSpace(k))
		if IsBannedHeader(lk) {
			stripped = append(stripped, lk)
			continue
		}
		if _, matched := MatchSecretPattern(v); matched {
			stripped = append(stripped, lk)
			continue
		}
		out[lk] = v
	}
	sort.Strings(stripped)
	if len(out) == 0 {
		return nil, stripped
	}
	return out, stripped
}

// RedactJSONBody recursively scrubs sensitive keys and secret patterns in a JSON payload.
// It returns the sanitized JSON bytes, whether any redaction occurred, and any decode error.
func RedactJSONBody(raw json.RawMessage) (json.RawMessage, bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return raw, false, nil
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return raw, false, err
	}

	changed := false
	scrubbed := redactAnyValue(root, &changed)
	if !changed {
		return raw, false, nil
	}
	encoded, err := json.Marshal(scrubbed)
	if err != nil {
		return raw, false, err
	}
	return json.RawMessage(encoded), true, nil
}

// RedactRawURL strips banned query parameters and scrubs secret patterns from query values
// while preserving path encoding, trailing slashes, parameter ordering, '+', and '?k' vs '?k='.
func RedactRawURL(rawURL string) (string, bool) {
	trimmed := rawURL
	changed := false
	if fragIdx := strings.IndexByte(trimmed, '#'); fragIdx >= 0 {
		trimmed = trimmed[:fragIdx]
		changed = true
	}
	qIdx := strings.IndexByte(trimmed, '?')
	if qIdx < 0 {
		return trimmed, changed
	}

	base := trimmed[:qIdx]
	rawQuery := trimmed[qIdx+1:]
	params := parseRawQueryParams(rawQuery)
	if len(params) == 0 {
		return trimmed, changed
	}

	kept := make([]QueryParam, 0, len(params))
	for _, qp := range params {
		if IsBannedQueryKey(qp.Key) {
			changed = true
			continue
		}
		if _, matched := MatchSecretPattern(qp.Value); matched {
			changed = true
			if qp.HasEquals {
				eq := strings.IndexByte(qp.Raw, '=')
				qp.Raw = qp.Raw[:eq+1] + RedactedSentinel
			} else {
				qp.Raw = RedactedSentinel
			}
			qp.Value = RedactedSentinel
		}
		kept = append(kept, qp)
	}
	if !changed {
		return trimmed, false
	}
	rebuiltQuery := RebuildRawQuery(kept)
	if rebuiltQuery == "" {
		return base, true
	}
	return base + "?" + rebuiltQuery, true
}

func redactAnyValue(v any, changed *bool) any {
	switch val := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, child := range val {
			if IsBannedBodyKey(k) {
				if str, ok := child.(string); !ok || str != redactedSentinel {
					if child != nil {
						*changed = true
						out[k] = redactedSentinel
						continue
					}
				}
			}
			out[k] = redactAnyValue(child, changed)
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = redactAnyValue(item, changed)
		}
		return out
	case string:
		if _, matched := MatchSecretPattern(val); matched {
			*changed = true
			return redactedSentinel
		}
		return val
	default:
		return v
	}
}

// inspectAndRedactLine enforces the Secret-Tripwire across headers, URL, and request body,
// returning metadata-only hits and scrubbing raw secret bytes in RAM.
func inspectAndRedactLine(line int, parsedURL *ParsedURL, reqHeaders, resHeaders map[string]string, reqBody *json.RawMessage) ([]TripwireHit, map[string]string, map[string]string) {
	var hits []TripwireHit

	cleanReqHeaders := inspectHeaderMap(line, "req_headers", reqHeaders, &hits)
	cleanResHeaders := inspectHeaderMap(line, "res_headers", resHeaders, &hits)

	if parsedURL != nil && len(parsedURL.QueryParams) > 0 {
		redactedParams := make([]QueryParam, len(parsedURL.QueryParams))
		urlChanged := false
		for i, qp := range parsedURL.QueryParams {
			redactedParams[i] = qp
			if IsBannedQueryKey(qp.Key) {
				hits = append(hits, TripwireHit{
					Line:     line,
					Location: "url.query",
					Category: "banned_query_param",
					Key:      strings.ToLower(qp.Key),
				})
				redactedParams[i].Value = redactedSentinel
				if qp.HasEquals {
					redactedParams[i].Raw = qp.Key + "=" + redactedSentinel
				}
				urlChanged = true
				continue
			}
			if pat, matched := MatchSecretPattern(qp.Value); matched {
				hits = append(hits, TripwireHit{
					Line:     line,
					Location: "url.query",
					Category: "secret_pattern_" + pat,
					Key:      qp.Key,
				})
				redactedParams[i].Value = redactedSentinel
				if qp.HasEquals {
					redactedParams[i].Raw = qp.Key + "=" + redactedSentinel
				}
				urlChanged = true
			}
		}
		if urlChanged {
			parsedURL.QueryParams = redactedParams
			parsedURL.RawQuery = RebuildRawQuery(redactedParams)
			parsedURL.CanonicalQueryKey = canonicalizeQueryParams(redactedParams)
			parsedURL.Raw = rebuildRawURL(*parsedURL)
		}
	}

	if reqBody != nil && len(bytes.TrimSpace(*reqBody)) > 0 && !bytes.Equal(bytes.TrimSpace(*reqBody), []byte("null")) {
		inspectRawBody(line, "req_body", *reqBody, &hits)
		if scrubbed, changed, err := RedactJSONBody(*reqBody); err == nil && changed {
			*reqBody = scrubbed
		} else if pat, matched := MatchSecretPattern(string(*reqBody)); matched {
			hits = append(hits, TripwireHit{
				Line:     line,
				Location: "req_body",
				Category: "secret_pattern_" + pat,
				Key:      "$",
			})
			*reqBody = json.RawMessage(`"` + redactedSentinel + `"`)
		}
	}

	return hits, cleanReqHeaders, cleanResHeaders
}

func inspectHeaderMap(line int, location string, headers map[string]string, hits *[]TripwireHit) map[string]string {
	if len(headers) == 0 {
		return nil
	}
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	clean := make(map[string]string, len(headers))
	for _, k := range keys {
		lk := strings.ToLower(strings.TrimSpace(k))
		v := headers[k]
		if IsBannedHeader(lk) {
			*hits = append(*hits, TripwireHit{
				Line:     line,
				Location: location,
				Category: "banned_header",
				Key:      lk,
			})
			continue
		}
		if pat, matched := MatchSecretPattern(v); matched {
			*hits = append(*hits, TripwireHit{
				Line:     line,
				Location: location,
				Category: "secret_pattern_" + pat,
				Key:      lk,
			})
			continue
		}
		clean[lk] = v
	}
	if len(clean) == 0 {
		return nil
	}
	return clean
}

func inspectRawBody(line int, location string, raw json.RawMessage, hits *[]TripwireHit) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return
	}
	inspectJSONValue(line, location, "$", root, hits)
}

func inspectJSONValue(line int, location, path string, v any, hits *[]TripwireHit) {
	switch val := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			child := val[k]
			childPath := path + "." + k
			if IsBannedBodyKey(k) {
				if str, ok := child.(string); (!ok || str != redactedSentinel) && child != nil {
					*hits = append(*hits, TripwireHit{
						Line:     line,
						Location: location,
						Category: "banned_body_key",
						Key:      childPath,
					})
					continue
				}
			}
			inspectJSONValue(line, location, childPath, child, hits)
		}
	case []any:
		for _, item := range val {
			inspectJSONValue(line, location, path+"[*]", item, hits)
		}
	case string:
		if pat, matched := MatchSecretPattern(val); matched {
			*hits = append(*hits, TripwireHit{
				Line:     line,
				Location: location,
				Category: "secret_pattern_" + pat,
				Key:      path,
			})
		}
	}
}
