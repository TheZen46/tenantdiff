// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package oracle

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/TheZen46/tenantdiff/internal/align"
	"github.com/TheZen46/tenantdiff/internal/config"
	"github.com/TheZen46/tenantdiff/internal/trace"
)

var nonMutableFieldNames = map[string]struct{}{
	"id": {}, "_id": {}, "uuid": {}, "uid": {},
	"created_at": {}, "updated_at": {}, "deleted_at": {}, "archived_at": {},
	"owner_id": {}, "tenant_id": {}, "org_id": {},
	"password": {}, "password_hash": {}, "secret": {}, "token": {},
	"api_key": {}, "access_token": {}, "refresh_token": {},
}

// MutationPayload holds the type-preserving mutation request body and target field expectation.
type MutationPayload struct {
	TargetField string
	BeforeValue string
	TargetValue string
	Body        []byte
}

var volatileMutationKeys = map[string]struct{}{
	"updated_at": {}, "modified_at": {}, "last_modified": {}, "timestamp": {},
	"request_id": {}, "trace_id": {}, "nonce": {}, "csrf_token": {}, "etag": {},
}

// MutationEvalInput supplies all live snapshots needed for causal write/delete evaluation.
type MutationEvalInput struct {
	Group                 align.AlignedGroup
	SourceActor           string
	ProbeActor            string
	Vector                align.ProbeVector
	SBefore               ProbeSnapshot
	SBefore2              *ProbeSnapshot
	Probe                 ProbeSnapshot
	SAfter                *ProbeSnapshot
	ControlProbeRB        *ProbeSnapshot
	ControlProbeAttempted bool
	IsSubAction           bool
	AsyncExhausted        bool
	TargetField           string
	BeforeValue           string
	TargetValue           string
	Config                *config.Config
	Baseline              *config.Baseline
}

// BuildSubActionPayload preserves any recorded JSON object body for single-resource sub-actions.
func BuildSubActionPayload(origReqBody json.RawMessage) MutationPayload {
	trimmed := bytes.TrimSpace(origReqBody)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return MutationPayload{}
	}
	if obj, ok := decodeJSONObject(trimmed); ok {
		if encoded, err := json.Marshal(obj); err == nil {
			return MutationPayload{Body: encoded}
		}
	}
	return MutationPayload{Body: trimmed}
}

var singleObjectEnvelopeKeys = []string{"data", "item", "result", "record"}

// BuildMutationPayload selects a clear-text readable string field from SBefore compatible
// with origReqBody (rejecting write-only/masked fields and unwrapping common single-object
// response envelopes such as $.data.<field>) and emits a non-noop JSON payload.
func BuildMutationPayload(method string, sBefore ProbeSnapshot, origReqBody, matchedBReqBody json.RawMessage, writeCanary string) (MutationPayload, bool) {
	if method == "DELETE" {
		return MutationPayload{}, true
	}
	beforeObj, ok := decodeJSONObject(sBefore.RawBody)
	if !ok {
		return MutationPayload{}, false
	}
	readable := make(map[string]string)
	collectStringPaths("$", beforeObj, readable, true)
	if len(readable) == 0 {
		return MutationPayload{}, false
	}

	reqObj, hasReqObj := decodeJSONObject(origReqBody)
	var readPath, writePath string
	if hasReqObj {
		reqStrings := make(map[string]string)
		collectStringPaths("$", reqObj, reqStrings, false)
		for _, p := range sortedMapKeys(reqStrings) {
			if rp, ok := resolveReadablePath(readable, p); ok {
				writePath, readPath = p, rp
				break
			}
		}
		if readPath == "" {
			return MutationPayload{}, false
		}
	} else {
		keys := sortedMapKeys(readable)
		readPath = keys[0]
		writePath = stripEnvelopePrefix(readPath)
		reqObj = make(map[string]any)
	}

	beforeVal := readable[readPath]
	var bVal string
	if bObj, ok := decodeJSONObject(matchedBReqBody); ok {
		bStrings := make(map[string]string)
		collectStringPaths("$", bObj, bStrings, false)
		for _, candPath := range []string{writePath, readPath} {
			if v, exists := bStrings[candPath]; exists && v != "" && !isMaskedString(v) && v != beforeVal {
				bVal = v
				break
			}
		}
	}

	targetVal := chooseTargetValue(beforeVal, bVal, writeCanary)
	setNestedJSONPath(reqObj, writePath, targetVal)
	encoded, err := json.Marshal(reqObj)
	if err != nil {
		return MutationPayload{}, false
	}
	return MutationPayload{
		TargetField: readPath,
		BeforeValue: beforeVal,
		TargetValue: targetVal,
		Body:        encoded,
	}, true
}

func resolveReadablePath(readable map[string]string, reqPath string) (string, bool) {
	if _, ok := readable[reqPath]; ok {
		return reqPath, true
	}
	suffix := strings.TrimPrefix(reqPath, "$")
	for _, env := range singleObjectEnvelopeKeys {
		cand := "$." + env + suffix
		if _, ok := readable[cand]; ok {
			return cand, true
		}
	}
	return "", false
}

func stripEnvelopePrefix(readPath string) string {
	for _, env := range singleObjectEnvelopeKeys {
		pref := "$." + env + "."
		if strings.HasPrefix(readPath, pref) {
			return "$." + strings.TrimPrefix(readPath, pref)
		}
	}
	return readPath
}

// EvaluateMutation deterministically evaluates a paired PUT/PATCH/DELETE probe with read-back.
func EvaluateMutation(in MutationEvalInput) Finding {
	compat := ProbeEvalInput{
		Group:       in.Group,
		SourceActor: in.SourceActor,
		ProbeActor:  in.ProbeActor,
		Vector:      in.Vector,
		A1:          in.SBefore,
		Probe:       in.Probe,
		Config:      in.Config,
		Baseline:    in.Baseline,
	}
	base := newBaseFinding(compat)
	p := in.Probe

	if p.TransportError != "" || p.StatusCode == 429 || p.StatusCode == 409 || p.StatusCode == 412 || p.StatusCode >= 500 || p.StatusCode < 100 {
		base.Status = StatusInconclusive
		base.Evidence.Reason = "mutation-infra-or-conflict"
		return base
	}
	if p.StatusCode == 202 {
		if in.AsyncExhausted {
			base.Status = StatusSkippedUnpaired
			base.Evidence.Reason = "async-202-unconfirmed"
			return base
		}
		if in.SAfter == nil {
			base.Status = StatusSkippedUnpaired
			base.Evidence.Reason = "async-202-unsupported"
			return base
		}
	}
	if p.StatusCode == 401 || p.StatusCode == 404 || p.StatusCode == 410 {
		base.Status = StatusPass
		base.Evidence.Reason = fmt.Sprintf("explicit-deny-%d", p.StatusCode)
		return base
	}
	if IsLoginRedirect(p.StatusCode, p.Location) || (p.StatusCode >= 300 && p.StatusCode < 400) {
		base.Status = StatusPass
		base.Evidence.Reason = "auth-wall-redirect"
		return base
	}
	if IsHTMLLoginWall(p.ContentType, p.RawBody) {
		base.Status = StatusPass
		base.Evidence.Reason = "auth-wall-html"
		return base
	}
	if p.StatusCode == 403 || p.StatusCode == 419 || p.StatusCode == 400 || p.StatusCode == 422 {
		if in.ProbeActor == "anonymous" && p.StatusCode == 403 {
			base.Status = StatusPass
			base.Evidence.Reason = "explicit-deny-403"
			return base
		}
		if in.ControlProbeAttempted {
			if in.ControlProbeRB != nil && in.ControlProbeRB.TransportError == "" &&
				in.ControlProbeRB.StatusCode >= 200 && in.ControlProbeRB.StatusCode <= 299 {
				base.Status = StatusPass
				base.Evidence.Reason = "authz-denied-verified-on-rb"
				return base
			}
			base.Status = StatusInconclusive
			base.Evidence.Reason = "HARNESS_CSRF_OR_VALIDATION_ERROR"
			return base
		}
		if in.Group.Method == "DELETE" && p.StatusCode == 403 {
			base.Status = StatusPass
			base.Evidence.Reason = "explicit-deny-403-no-rb-write-control"
			return base
		}
		base.Status = StatusInconclusive
		base.Evidence.Reason = "HARNESS_CSRF_OR_VALIDATION_ERROR"
		return base
	}
	if p.StatusCode < 200 || p.StatusCode > 299 {
		base.Status = StatusInconclusive
		base.Evidence.Reason = fmt.Sprintf("unexpected-mutation-status-%d", p.StatusCode)
		return base
	}

	if in.IsSubAction {
		if in.SAfter == nil || in.SAfter.TransportError != "" || in.SAfter.StatusCode >= 500 || in.SAfter.StatusCode == 429 {
			base.Status = StatusInconclusive
			base.Evidence.Reason = "readback-s-after-failed"
			return base
		}
		if in.SAfter.StatusCode == 404 || in.SAfter.StatusCode == 410 {
			return applyBaseline(compat, base, StatusConfirmed, inferMutationRuleID(in), BasisCausalWriteC4, "causal-subaction-delete-404", []string{"status_code"}, nil, 1, 0, false)
		}
		if in.SAfter.StatusCode >= 200 && in.SAfter.StatusCode <= 299 {
			var pathVol map[string]struct{}
			if in.SBefore2 != nil {
				pathVol = BuildVolatilityMask(in.SBefore.Leaves, in.SBefore2.Leaves)
			}
			if changed := DetectSoftDeleteTransition(in.SBefore.Leaves, in.SAfter.Leaves); len(changed) > 0 {
				return applyBaseline(compat, base, StatusConfirmed, inferMutationRuleID(in), BasisCausalWriteC4, "causal-subaction-state-change", changed, nil, len(changed), 0, false)
			}
			if changed := DetectNonVolatileStateChange(in.SBefore.Leaves, in.SAfter.Leaves, pathVol); len(changed) > 0 {
				return applyBaseline(compat, base, StatusConfirmed, inferMutationRuleID(in), BasisCausalWriteC4, "causal-subaction-state-change", changed, nil, len(changed), 0, false)
			}
			base.Status = StatusPass
			base.Evidence.Reason = "silent-ignore-no-state-change"
			return base
		}
		base.Status = StatusInconclusive
		base.Evidence.Reason = fmt.Sprintf("unexpected-subaction-readback-%d", in.SAfter.StatusCode)
		return base
	}

	if in.Group.Method == "DELETE" {
		if in.SAfter == nil || in.SAfter.TransportError != "" || in.SAfter.StatusCode >= 500 || in.SAfter.StatusCode == 429 {
			base.Status = StatusInconclusive
			base.Evidence.Reason = "readback-s-after-failed"
			return base
		}
		if in.SAfter.StatusCode == 404 || in.SAfter.StatusCode == 410 {
			return applyBaseline(compat, base, StatusConfirmed, inferMutationRuleID(in), BasisCausalWriteC4, "causal-delete-404", []string{"status_code"}, nil, 1, 0, false)
		}
		if in.SAfter.StatusCode >= 200 && in.SAfter.StatusCode <= 299 {
			if changed := DetectSoftDeleteTransition(in.SBefore.Leaves, in.SAfter.Leaves); len(changed) > 0 {
				return applyBaseline(compat, base, StatusConfirmed, inferMutationRuleID(in), BasisCausalWriteC4, "causal-soft-delete-confirmed", changed, nil, len(changed), 0, false)
			}
			base.Status = StatusPass
			base.Evidence.Reason = "silent-ignore-no-delete-effect"
			return base
		}
		base.Status = StatusInconclusive
		base.Evidence.Reason = fmt.Sprintf("unexpected-delete-readback-%d", in.SAfter.StatusCode)
		return base
	}

	if in.SAfter == nil || in.SAfter.TransportError != "" || in.SAfter.StatusCode < 200 || in.SAfter.StatusCode > 299 || len(in.SAfter.Leaves) == 0 {
		base.Status = StatusInconclusive
		base.Evidence.Reason = "readback-s-after-failed"
		return base
	}
	afterVal, ok := leafValueAtPath(in.SAfter.Leaves, in.TargetField)
	if ok && in.TargetValue != "" && in.TargetValue != in.BeforeValue && afterVal == in.TargetValue {
		return applyBaseline(compat, base, StatusConfirmed, inferMutationRuleID(in), BasisCausalWriteC4, "causal-write-confirmed", []string{in.TargetField}, nil, 1, 0, false)
	}
	base.Status = StatusPass
	base.Evidence.Reason = "silent-ignore-no-state-change"
	return base
}

func inferMutationRuleID(in MutationEvalInput) RuleID {
	if in.ProbeActor == "anonymous" {
		return RuleBOLAUnauth
	}
	if in.Group.IsAdminOnly || isCrossRoleSameTenant(in.Config, in.SourceActor, in.ProbeActor) {
		return RuleBFLAAction
	}
	return RuleBOLAMutation
}

// DetectSoftDeleteTransition checks whether soft-delete markers transitioned from S_before to S_after.
func DetectSoftDeleteTransition(before, after []trace.JSONLeaf) []string {
	bMap := make(map[string]trace.JSONLeaf, len(before))
	for _, l := range before {
		bMap[l.Path] = l
	}
	var changed []string
	for _, al := range after {
		bl, hadBefore := bMap[al.Path]
		key := lastKeyLower(al.Path)
		switch key {
		case "deleted_at", "archived_at":
			if al.Type == trace.LeafString && al.Value != "" && (!hadBefore || bl.Type == trace.LeafNull || bl.Value == "") {
				changed = append(changed, al.Path)
			}
		case "deleted", "is_deleted", "archived", "is_archived":
			if al.Type == trace.LeafBool && al.Value == "true" && (!hadBefore || bl.Value != "true") {
				changed = append(changed, al.Path)
			}
		case "active", "is_active", "enabled":
			if al.Type == trace.LeafBool && al.Value == "false" && hadBefore && bl.Value == "true" {
				changed = append(changed, al.Path)
			}
		case "status", "state":
			low := strings.ToLower(al.Value)
			if al.Type == trace.LeafString && (low == "deleted" || low == "archived" || low == "inactive" || low == "removed" || low == "disabled") && (!hadBefore || !strings.EqualFold(bl.Value, al.Value)) {
				changed = append(changed, al.Path)
			}
		}
	}
	return dedupeSorted(changed)
}

// DetectNonVolatileStateChange returns sorted JSON paths whose stable values changed between
// before and after while excluding volatile baseline paths, timestamps, and pagination fields.
func DetectNonVolatileStateChange(before, after []trace.JSONLeaf, pathVol map[string]struct{}) []string {
	mBefore := groupLeavesByPath(before)
	mAfter := groupLeavesByPath(after)
	var changed []string
	seen := make(map[string]struct{})
	check := func(p string) {
		if _, dup := seen[p]; dup {
			return
		}
		seen[p] = struct{}{}
		if _, vol := pathVol[p]; vol || IsPaginationPath(p) {
			return
		}
		if _, isVolKey := volatileMutationKeys[lastKeyLower(p)]; isVolKey {
			return
		}
		if mBefore[p] != mAfter[p] {
			changed = append(changed, p)
		}
	}
	for p := range mBefore {
		check(p)
	}
	for p := range mAfter {
		check(p)
	}
	return dedupeSorted(changed)
}

func decodeJSONObject(raw []byte) (map[string]any, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || len(obj) == 0 {
		return nil, false
	}
	return obj, true
}

func collectStringPaths(prefix string, obj map[string]any, out map[string]string, filterMutable bool) {
	for k, v := range obj {
		p := prefix + "." + k
		switch val := v.(type) {
		case string:
			if filterMutable {
				if _, blocked := nonMutableFieldNames[strings.ToLower(k)]; blocked || IsPaginationPath(p) || isMaskedString(val) {
					continue
				}
			}
			out[p] = val
		case map[string]any:
			collectStringPaths(p, val, out, filterMutable)
		}
	}
}

func isMaskedString(s string) bool {
	t := strings.TrimSpace(s)
	if t == "" || t == trace.RedactedSentinel || strings.EqualFold(t, "redacted") || strings.EqualFold(t, "masked") {
		return true
	}
	if len(t) >= 3 && strings.Trim(t, "*•xX#") == "" {
		return true
	}
	return false
}

func chooseTargetValue(beforeVal, bVal, writeCanary string) string {
	isEmail := reEmail.MatchString(beforeVal)
	cand := strings.TrimSpace(writeCanary)
	if cand == "" {
		cand = bVal
	}
	if cand == "" {
		cand = "tenantdiff-write-canary"
	}
	if isEmail && !reEmail.MatchString(cand) {
		if reEmail.MatchString(bVal) && bVal != beforeVal {
			return bVal
		}
		cand = "td-canary@example.invalid"
		if cand == beforeVal {
			return "td-canary-2@example.invalid"
		}
		return cand
	}
	if cand == beforeVal {
		if bVal != "" && bVal != beforeVal {
			return bVal
		}
		return cand + "-2"
	}
	return cand
}

func setNestedJSONPath(obj map[string]any, path, val string) {
	parts := strings.Split(strings.TrimPrefix(path, "$."), ".")
	cur := obj
	for i := 0; i < len(parts)-1; i++ {
		next, ok := cur[parts[i]].(map[string]any)
		if !ok {
			next = make(map[string]any)
			cur[parts[i]] = next
		}
		cur = next
	}
	cur[parts[len(parts)-1]] = val
}

func leafValueAtPath(leaves []trace.JSONLeaf, path string) (string, bool) {
	for _, l := range leaves {
		if l.Path == path {
			return l.Value, true
		}
	}
	return "", false
}

func sortedMapKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
