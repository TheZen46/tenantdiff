// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package oracle

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/TheZen46/tenantdiff/internal/align"
	"github.com/TheZen46/tenantdiff/internal/config"
	"github.com/TheZen46/tenantdiff/internal/trace"
)

var (
	reUUID  = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reULID  = regexp.MustCompile(`(?i)^[0-7][0-9A-HJKMNP-TV-Z]{25}$`)
	reHex16 = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
	reEmail = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]{2,}$`)
	reDate  = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?$`)
)

var collectionEnvelopeKeys = []string{
	"items", "data", "results", "records", "rows", "entries", "list", "values",
}

var paginationLeafKeys = map[string]struct{}{
	"total": {}, "total_count": {}, "totalcount": {}, "count": {},
	"page": {}, "per_page": {}, "limit": {}, "offset": {},
	"cursor": {}, "next_cursor": {}, "prev_cursor": {},
	"has_more": {}, "has_next": {},
}

type leafKey struct {
	path string
	typ  trace.LeafType
	val  string
}

// ComputeCardinality extracts collection cardinality from raw JSON using UseNumber().
func ComputeCardinality(raw []byte) (int, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return 0, false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return 0, false
	}
	switch v := root.(type) {
	case []any:
		return len(v), true
	case map[string]any:
		for _, k := range collectionEnvelopeKeys {
			if arr, ok := v[k].([]any); ok {
				return len(arr), true
			}
		}
		var soleArr []any
		arrCount := 0
		for _, child := range v {
			if arr, ok := child.([]any); ok {
				soleArr = arr
				arrCount++
			}
		}
		if arrCount == 1 {
			return len(soleArr), true
		}
		if len(v) > 0 {
			return 1, false
		}
		return 0, false
	default:
		return 0, false
	}
}

// ExtractInputTokens collects path, query, custom header, and body tokens for Input_Tokens echo subtraction.
func ExtractInputTokens(vec align.ProbeVector, extraTokens []string) map[string]struct{} {
	tokens := make(map[string]struct{})
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" {
			tokens[s] = struct{}{}
			if dec, err := url.PathUnescape(s); err == nil && dec != "" {
				tokens[dec] = struct{}{}
			}
		}
	}
	for _, seg := range strings.Split(vec.EscapedPath, "/") {
		add(seg)
	}
	if vec.RawQuery != "" {
		for _, part := range strings.Split(vec.RawQuery, "&") {
			if eq := strings.IndexByte(part, '='); eq >= 0 {
				add(part[:eq])
				add(part[eq+1:])
			} else {
				add(part)
			}
		}
	}
	for _, v := range vec.Headers {
		add(v)
	}
	for _, tok := range extraTokens {
		add(tok)
	}
	return tokens
}

// BuildVolatilityMask computes paths whose value or type changed between A1 and A2.
func BuildVolatilityMask(a1, a2 []trace.JSONLeaf) map[string]struct{} {
	vol := make(map[string]struct{})
	if len(a2) == 0 {
		return vol
	}
	m1 := groupLeavesByPath(a1)
	m2 := groupLeavesByPath(a2)
	for p, s1 := range m1 {
		if s2, ok := m2[p]; !ok || s1 != s2 {
			vol[p] = struct{}{}
		}
	}
	for p := range m2 {
		if _, ok := m1[p]; !ok {
			vol[p] = struct{}{}
		}
	}
	return vol
}

func groupLeavesByPath(leaves []trace.JSONLeaf) map[string]string {
	grouped := make(map[string][]string)
	for _, l := range leaves {
		grouped[l.Path] = append(grouped[l.Path], string(l.Type)+":"+l.Value)
	}
	out := make(map[string]string, len(grouped))
	for p, vals := range grouped {
		sort.Strings(vals)
		out[p] = strings.Join(vals, "\x1f")
	}
	return out
}

// BuildSharedSets computes V_shared_envelope and (iff bOwn.ItemCount >= 1) V_shared_item.
func BuildSharedSets(a1, bOwn ProbeSnapshot, pathVol map[string]struct{}) (map[leafKey]struct{}, map[leafKey]struct{}, bool) {
	sharedEnv := make(map[leafKey]struct{})
	sharedItem := make(map[leafKey]struct{})
	hasItemBaseline := bOwn.ItemCount >= 1

	bSet := stableLeafSet(bOwn.Leaves, pathVol)
	for k := range stableLeafSet(a1.Leaves, pathVol) {
		if _, ok := bSet[k]; !ok {
			continue
		}
		if strings.Contains(k.path, "[*]") {
			if hasItemBaseline {
				sharedItem[k] = struct{}{}
			}
		} else {
			sharedEnv[k] = struct{}{}
		}
	}
	if !hasItemBaseline {
		return sharedEnv, nil, false
	}
	return sharedEnv, sharedItem, true
}

func stableLeafSet(leaves []trace.JSONLeaf, pathVol map[string]struct{}) map[leafKey]struct{} {
	out := make(map[leafKey]struct{}, len(leaves))
	for _, l := range leaves {
		if _, volatile := pathVol[l.Path]; volatile {
			continue
		}
		out[leafKey{path: l.Path, typ: l.Type, val: l.Value}] = struct{}{}
	}
	return out
}

func stableMultiset(leaves []trace.JSONLeaf, pathVol map[string]struct{}) map[leafKey]int {
	out := make(map[leafKey]int, len(leaves))
	for _, l := range leaves {
		if _, volatile := pathVol[l.Path]; volatile {
			continue
		}
		out[leafKey{path: l.Path, typ: l.Type, val: l.Value}]++
	}
	return out
}

func snapshotsStableEqual(a, b ProbeSnapshot, pathVol map[string]struct{}) bool {
	if a.HasCollection != b.HasCollection || a.ItemCount != b.ItemCount {
		return false
	}
	ma := stableMultiset(a.Leaves, pathVol)
	mb := stableMultiset(b.Leaves, pathVol)
	if len(ma) != len(mb) {
		return false
	}
	for k, ca := range ma {
		if mb[k] != ca {
			return false
		}
	}
	return true
}

// ClassifyAtomicEntropy enforces the anti-KC-1 guard on C2:
// strings containing whitespace or length > 128 never promote to CONFIRMED and degrade prose to SUSPECTED.
func ClassifyAtomicEntropy(leaf trace.JSONLeaf) (strong bool, uniqueID bool, proseDowngrade bool) {
	if leaf.Type != trace.LeafString {
		return false, false, false
	}
	v := leaf.Value
	if v == "" || v == trace.RedactedSentinel {
		return false, false, false
	}
	if strings.ContainsAny(v, " \t\r\n") || len(v) > 128 {
		// Prose/Markdown text with substantial content triggers SUSPECTED downgrade, never C2 CONFIRMED.
		if len(strings.TrimSpace(v)) >= 12 {
			return false, false, true
		}
		return false, false, false
	}
	if reDate.MatchString(v) {
		return false, false, false
	}
	if reUUID.MatchString(v) || reULID.MatchString(v) || reEmail.MatchString(v) || reHex16.MatchString(v) {
		return true, true, false
	}
	if len(v) >= 12 && charClassCount(v) >= 2 && shannonEntropy(v) >= 3.0 {
		return true, true, false
	}
	return false, false, false
}

func charClassCount(s string) int {
	var hasLower, hasUpper, hasDigit, hasSym bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= '0' && c <= '9':
			hasDigit = true
		default:
			hasSym = true
		}
	}
	n := 0
	for _, b := range []bool{hasLower, hasUpper, hasDigit, hasSym} {
		if b {
			n++
		}
	}
	return n
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	h := 0.0
	for _, c := range counts {
		if c > 0 {
			p := float64(c) / n
			h -= p * math.Log2(p)
		}
	}
	return h
}

// IsPaginationPath reports whether the terminal JSON key represents pagination or count metadata.
func IsPaginationPath(jsonPath string) bool {
	lastDot := strings.LastIndexByte(jsonPath, '.')
	if lastDot < 0 {
		return false
	}
	key := strings.ToLower(strings.TrimSuffix(jsonPath[lastDot+1:], "[*]"))
	_, ok := paginationLeafKeys[key]
	return ok
}

// IsSoftErrorResponse detects HTTP 2xx soft-denial payloads (ok:false / error envelopes absent in A1).
func IsSoftErrorResponse(a1, probe ProbeSnapshot) bool {
	if len(probe.Leaves) == 0 {
		return false
	}
	a1Vals := make(map[leafKey]struct{}, len(a1.Leaves))
	for _, l := range a1.Leaves {
		a1Vals[leafKey{path: l.Path, typ: l.Type, val: l.Value}] = struct{}{}
	}
	hasSignal := false
	hasNonErrorPayload := false
	for _, l := range probe.Leaves {
		key := lastKeyLower(l.Path)
		if (key == "ok" || key == "success" || key == "authorized" || key == "allowed") && l.Type == trace.LeafBool && l.Value == "false" {
			if _, inA1 := a1Vals[leafKey{path: l.Path, typ: l.Type, val: l.Value}]; !inA1 {
				return true
			}
		}
		if key == "error" || key == "err" || key == "error_code" || key == "message" || key == "detail" || key == "reason" || key == "status" || key == "code" {
			if (key == "error" || key == "err" || key == "error_code") && l.Value != "" && l.Value != "null" && l.Value != "false" {
				if _, inA1 := a1Vals[leafKey{path: l.Path, typ: l.Type, val: l.Value}]; !inA1 {
					hasSignal = true
				}
			}
			continue
		}
		hasNonErrorPayload = true
	}
	return hasSignal && !hasNonErrorPayload
}

func lastKeyLower(jsonPath string) string {
	idx := strings.LastIndexByte(jsonPath, '.')
	if idx < 0 {
		return strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(jsonPath, "$"), "[*]"))
	}
	return strings.ToLower(strings.TrimSuffix(jsonPath[idx+1:], "[*]"))
}

// IsLoginRedirect reports whether status/Location redirects to an auth/login route.
func IsLoginRedirect(status int, location string) bool {
	if status != 301 && status != 302 && status != 303 && status != 307 && status != 308 {
		return false
	}
	lower := strings.ToLower(strings.TrimSpace(location))
	if u, err := url.Parse(lower); err == nil {
		lower = u.Path
	}
	for _, m := range []string{"login", "signin", "sign-in", "oauth", "sso", "auth/"} {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

// IsHTMLLoginWall reports whether an HTTP 2xx body is an HTML login form rather than API JSON.
func IsHTMLLoginWall(contentType string, body []byte) bool {
	low := strings.ToLower(string(body))
	return strings.Contains(strings.ToLower(contentType), "text/html") && strings.Contains(low, "<form") &&
		(strings.Contains(low, `type="password"`) || strings.Contains(low, `type='password'`) ||
			strings.Contains(low, "login") || strings.Contains(low, "sign in"))
}

// MatchCanaries returns logical canary names matched in leaves (excluding Input_Tokens),
// and the subset of JSON paths where those matches appeared. Raw canary values are never returned.
func MatchCanaries(leaves []trace.JSONLeaf, canaries []config.Canary, actorID string, allowAdmin bool, inputTokens map[string]struct{}) ([]string, []string) {
	if len(canaries) == 0 || len(leaves) == 0 {
		return nil, nil
	}
	var names []string
	fieldSet := make(map[string]struct{})
	for idx, c := range canaries {
		if c.Value == "" {
			continue
		}
		if strings.EqualFold(c.Scope, "admin") && !allowAdmin {
			continue
		}
		matched := false
		for _, l := range leaves {
			if l.Value == "" {
				continue
			}
			if _, echoed := inputTokens[l.Value]; echoed {
				continue
			}
			if strings.Contains(l.Value, c.Value) {
				matched = true
				fieldSet[l.Path] = struct{}{}
			}
		}
		if matched {
			names = append(names, CanaryLogicalName(actorID, idx, c))
		}
	}
	fields := make([]string, 0, len(fieldSet))
	for f := range fieldSet {
		fields = append(fields, f)
	}
	sort.Strings(fields)
	return names, fields
}

// CanaryLogicalName returns the safe symbolic label for a canary (never its raw secret value).
func CanaryLogicalName(actorID string, idx int, c config.Canary) string {
	if name := strings.TrimSpace(c.Name); name != "" {
		return name
	}
	if actorID == "" {
		actorID = "actor"
	}
	return fmt.Sprintf("canary_%s_%d", actorID, idx+1)
}
