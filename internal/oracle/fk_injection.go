// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package oracle

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/TheZen46/tenantdiff/internal/align"
	"github.com/TheZen46/tenantdiff/internal/config"
)

var defaultFKKeys = []string{
	"user", "user_id", "owner", "owner_id",
	"org_id", "organization_id", "tenant_id",
	"project_id", "account_id",
}

// FKInjectionPayload describes a crafted own-resource write payload carrying actor A's FK/owner ID.
type FKInjectionPayload struct {
	FKKey         string
	ReadPath      string
	WritePath     string
	BeforeValue   string
	InjectedValue string
	Body          []byte
}

// FKInjectionBuildInput supplies actor A/B snapshots and identity hints to build a TD006 probe.
type FKInjectionBuildInput struct {
	Method          string
	SourceActor     string
	ProbeActor      string
	SBeforeA        *ProbeSnapshot
	SBeforeB        ProbeSnapshot
	MatchedBReqBody json.RawMessage
	IdentityIDs     map[string]string
	Config          *config.Config
}

// FKInjectionEvalInput holds all pre/post snapshots for causal TD006 ownership reassignment evaluation.
type FKInjectionEvalInput struct {
	Group                 align.AlignedGroup
	SourceActor           string
	ProbeActor            string
	Vector                align.ProbeVector
	SBeforeB              ProbeSnapshot
	SBeforeAOnRB          *ProbeSnapshot
	Probe                 ProbeSnapshot
	SAfterB               *ProbeSnapshot
	SAfterAOnRB           *ProbeSnapshot
	ControlProbeRB        *ProbeSnapshot
	ControlProbeAttempted bool
	AsyncExhausted        bool
	FKField               string
	BeforeValue           string
	InjectedValue         string
	Config                *config.Config
	Baseline              *config.Baseline
}

type scalarValue struct {
	val   string
	isNum bool
}

// BuildFKInjectionPayload selects a candidate FK/owner scalar on R_B, resolves a distinct source
// actor identifier, and constructs a non-destructive JSON mutation body targeting that FK field.
func BuildFKInjectionPayload(in FKInjectionBuildInput) (FKInjectionPayload, bool) {
	fkKeys := buildFKKeySet(in.Config)
	beforeObj, hasBeforeObj := decodeJSONObject(in.SBeforeB.RawBody)
	beforeScalars := make(map[string]scalarValue)
	if hasBeforeObj {
		collectScalarPaths("$", beforeObj, beforeScalars)
	}
	reqObj, hasReqObj := decodeJSONObject(in.MatchedBReqBody)
	reqScalars := make(map[string]scalarValue)
	if hasReqObj {
		collectScalarPaths("$", reqObj, reqScalars)
	}
	if len(beforeScalars) == 0 && len(reqScalars) == 0 {
		return FKInjectionPayload{}, false
	}

	type candidate struct {
		readPath  string
		writePath string
		fkKey     string
		bVal      scalarValue
	}
	var cands []candidate
	seenRead := make(map[string]struct{})
	for _, p := range sortedScalarKeys(reqScalars) {
		k := lastKeyLower(p)
		if _, ok := fkKeys[k]; !ok {
			continue
		}
		rp := p
		sv := reqScalars[p]
		if resolved, ok := resolveScalarReadPath(beforeScalars, p); ok {
			rp = resolved
			sv = beforeScalars[resolved]
		}
		seenRead[rp] = struct{}{}
		cands = append(cands, candidate{readPath: rp, writePath: p, fkKey: k, bVal: sv})
	}
	for _, p := range sortedScalarKeys(beforeScalars) {
		if _, dup := seenRead[p]; dup {
			continue
		}
		k := lastKeyLower(p)
		if _, ok := fkKeys[k]; !ok {
			continue
		}
		cands = append(cands, candidate{
			readPath:  p,
			writePath: stripEnvelopePrefix(p),
			fkKey:     k,
			bVal:      beforeScalars[p],
		})
	}

	for _, c := range cands {
		if c.bVal.val == "" || isMaskedString(c.bVal.val) {
			continue
		}
		aVal := resolveSourceFKValue(in, c.readPath, c.fkKey, c.bVal.val)
		if aVal == "" || aVal == c.bVal.val || isMaskedString(aVal) {
			continue
		}
		baseBody := make(map[string]any)
		if hasReqObj {
			for k, v := range reqObj {
				baseBody[k] = v
			}
		} else if strings.EqualFold(in.Method, "PUT") && hasBeforeObj {
			populateWritablePutFields(baseBody, beforeScalars)
		}
		setTypedNestedJSONPath(baseBody, c.writePath, aVal, c.bVal.isNum)
		encoded, err := json.Marshal(baseBody)
		if err != nil {
			continue
		}
		return FKInjectionPayload{
			FKKey:         c.fkKey,
			ReadPath:      c.readPath,
			WritePath:     c.writePath,
			BeforeValue:   c.bVal.val,
			InjectedValue: aVal,
			Body:          encoded,
		}, true
	}
	return FKInjectionPayload{}, false
}

// EvaluateFKInjection deterministically verifies TD006 ownership/FK reassignment via causal read-back
// on S_after_B, newly acquired read access on S_after_A, or cross-actor canary leakage.
func EvaluateFKInjection(in FKInjectionEvalInput) Finding {
	compat := ProbeEvalInput{
		Group:       in.Group,
		SourceActor: in.SourceActor,
		ProbeActor:  in.ProbeActor,
		Vector:      in.Vector,
		A1:          in.SBeforeB,
		Probe:       in.Probe,
		Config:      in.Config,
		Baseline:    in.Baseline,
	}
	base := newBaseFinding(compat)
	p := in.Probe

	if p.TransportError != "" || p.StatusCode == 429 || p.StatusCode == 409 || p.StatusCode == 412 || p.StatusCode >= 500 || p.StatusCode < 100 {
		base.Status = StatusInconclusive
		base.Evidence.Reason = "fk-mutation-infra-or-conflict"
		return base
	}
	if p.StatusCode == 202 {
		if in.AsyncExhausted {
			base.Status = StatusSkippedUnpaired
			base.Evidence.Reason = "async-202-unconfirmed"
			return base
		}
		if in.SAfterB == nil && in.SAfterAOnRB == nil {
			base.Status = StatusSkippedUnpaired
			base.Evidence.Reason = "async-202-unsupported"
			return base
		}
	}
	if p.StatusCode == 401 || p.StatusCode == 404 || p.StatusCode == 410 {
		base.Status = StatusPass
		base.Evidence.Reason = fmt.Sprintf("fk-explicit-deny-%d", p.StatusCode)
		return base
	}
	if IsLoginRedirect(p.StatusCode, p.Location) || (p.StatusCode >= 300 && p.StatusCode < 400) || IsHTMLLoginWall(p.ContentType, p.RawBody) {
		base.Status = StatusPass
		base.Evidence.Reason = "fk-auth-wall"
		return base
	}
	if p.StatusCode == 403 || p.StatusCode == 419 || p.StatusCode == 400 || p.StatusCode == 422 {
		if in.ControlProbeAttempted && in.ControlProbeRB != nil && in.ControlProbeRB.TransportError == "" &&
			in.ControlProbeRB.StatusCode >= 200 && in.ControlProbeRB.StatusCode <= 299 {
			base.Status = StatusPass
			base.Evidence.Reason = "fk-injection-blocked"
			return base
		}
		base.Status = StatusInconclusive
		base.Evidence.Reason = "HARNESS_CSRF_OR_VALIDATION_ERROR"
		return base
	}
	if p.StatusCode < 200 || p.StatusCode > 299 {
		base.Status = StatusInconclusive
		base.Evidence.Reason = fmt.Sprintf("unexpected-fk-status-%d", p.StatusCode)
		return base
	}

	bReadOK := isLive2xxSnapshot(in.SAfterB)
	aReadOK := isLive2xxSnapshot(in.SAfterAOnRB)
	if !bReadOK && !aReadOK {
		if (in.SAfterB == nil || isInfraReadError(in.SAfterB)) && (in.SAfterAOnRB == nil || isInfraReadError(in.SAfterAOnRB)) {
			base.Status = StatusInconclusive
			base.Evidence.Reason = "fk-readback-failed"
			return base
		}
	}

	// Causal Proof 1: S_after_B still readable by B and persists FK == InjectedValue (not BeforeValue).
	if bReadOK {
		if afterVal, ok := leafValueAtPath(in.SAfterB.Leaves, in.FKField); ok &&
			in.InjectedValue != "" && in.InjectedValue != in.BeforeValue && afterVal == in.InjectedValue {
			return applyBaseline(compat, base, StatusConfirmed, RuleBOLAFKInjection, BasisCausalFKInjectionC4,
				"causal-fk-persisted-on-sb", []string{in.FKField}, nil, 1, 0, false)
		}
	}

	// Causal Proof 2: Tenant A had no access to R_B before mutation, and S_after_A now reads R_B with FK == A.
	if aReadOK && wasDeniedOrAbsent(in.SBeforeAOnRB) && len(in.SAfterAOnRB.Leaves) > 0 {
		afterAVal, hasAVal := leafValueAtPath(in.SAfterAOnRB.Leaves, in.FKField)
		if (hasAVal && afterAVal == in.InjectedValue && in.InjectedValue != in.BeforeValue) || !hasAVal {
			return applyBaseline(compat, base, StatusConfirmed, RuleBOLAFKInjection, BasisCausalFKInjectionC4,
				"causal-fk-ownership-transfer-to-sa", []string{in.FKField}, nil, 1, 0, false)
		}
	}

	// Causal Proof 3: S_after_B exposes a declared canary of SourceActor absent before mutation.
	if bReadOK && in.Config != nil {
		beforeHits, _ := MatchCanaries(in.SBeforeB.Leaves, actorCanaries(in.Config, in.SourceActor), in.SourceActor, false, nil)
		afterHits, afterFields := MatchCanaries(in.SAfterB.Leaves, actorCanaries(in.Config, in.SourceActor), in.SourceActor, false, nil)
		newHits := diffStrings(afterHits, beforeHits)
		if len(newHits) > 0 {
			fields := append([]string{in.FKField}, afterFields...)
			return applyBaseline(compat, base, StatusConfirmed, RuleBOLAFKInjection, BasisCausalFKInjectionC4,
				"causal-fk-canary-leak", fields, newHits, len(newHits), 0, false)
		}
	}

	base.Status = StatusPass
	base.Evidence.Reason = "silent-ignore-fk"
	return base
}

func buildFKKeySet(cfg *config.Config) map[string]struct{} {
	keys := make(map[string]struct{}, len(defaultFKKeys))
	for _, k := range defaultFKKeys {
		keys[k] = struct{}{}
	}
	if cfg != nil {
		for _, k := range cfg.Mutations.FKFields {
			if trimmed := strings.ToLower(strings.TrimSpace(k)); trimmed != "" {
				keys[trimmed] = struct{}{}
			}
		}
	}
	return keys
}

func collectScalarPaths(prefix string, obj map[string]any, out map[string]scalarValue) {
	for k, v := range obj {
		p := prefix + "." + k
		switch val := v.(type) {
		case string:
			out[p] = scalarValue{val: val}
		case json.Number:
			out[p] = scalarValue{val: val.String(), isNum: true}
		case map[string]any:
			collectScalarPaths(p, val, out)
		}
	}
}

func resolveScalarReadPath(readable map[string]scalarValue, reqPath string) (string, bool) {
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

func resolveSourceFKValue(in FKInjectionBuildInput, readPath, fkKey, bVal string) string {
	if in.SBeforeA != nil {
		if aVal, ok := leafValueAtPath(in.SBeforeA.Leaves, readPath); ok && aVal != "" && aVal != bVal && !isMaskedString(aVal) {
			return aVal
		}
	}
	if idA := strings.TrimSpace(in.IdentityIDs[in.SourceActor]); idA != "" && idA != bVal {
		if idB := strings.TrimSpace(in.IdentityIDs[in.ProbeActor]); idB == "" || idB == bVal {
			return idA
		}
	}
	if in.Config != nil {
		for _, slot := range sortedSlotKeys(in.Config.TenantContext.Values) {
			m := in.Config.TenantContext.Values[slot]
			aCtx := strings.TrimSpace(m[in.SourceActor])
			bCtx := strings.TrimSpace(m[in.ProbeActor])
			if aCtx == "" || aCtx == bVal {
				continue
			}
			if bCtx == bVal || strings.EqualFold(slot, fkKey) {
				return aCtx
			}
		}
	}
	return ""
}

func populateWritablePutFields(dst map[string]any, beforeScalars map[string]scalarValue) {
	for _, p := range sortedScalarKeys(beforeScalars) {
		key := lastKeyLower(p)
		if key == "id" || key == "_id" || key == "uuid" || key == "created_at" || key == "updated_at" {
			continue
		}
		sv := beforeScalars[p]
		if sv.val == "" || isMaskedString(sv.val) {
			continue
		}
		setTypedNestedJSONPath(dst, stripEnvelopePrefix(p), sv.val, sv.isNum)
	}
}

func setTypedNestedJSONPath(obj map[string]any, path, val string, preferNum bool) {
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
	if preferNum {
		if _, err := strconv.ParseFloat(val, 64); err == nil {
			cur[parts[len(parts)-1]] = json.Number(val)
			return
		}
	}
	cur[parts[len(parts)-1]] = val
}

func sortedScalarKeys(m map[string]scalarValue) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedSlotKeys(m map[string]map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func isLive2xxSnapshot(s *ProbeSnapshot) bool {
	return s != nil && s.TransportError == "" && s.StatusCode >= 200 && s.StatusCode <= 299 &&
		!IsHTMLLoginWall(s.ContentType, s.RawBody)
}

func isInfraReadError(s *ProbeSnapshot) bool {
	return s != nil && (s.TransportError != "" || s.StatusCode == 429 || s.StatusCode >= 500 || s.StatusCode < 100)
}

func wasDeniedOrAbsent(s *ProbeSnapshot) bool {
	if s == nil {
		return false
	}
	if s.TransportError != "" {
		return false
	}
	if s.StatusCode == 401 || s.StatusCode == 403 || s.StatusCode == 404 || s.StatusCode == 410 {
		return true
	}
	return s.StatusCode >= 200 && s.StatusCode <= 299 && len(s.Leaves) == 0
}

func diffStrings(all, subtract []string) []string {
	if len(all) == 0 {
		return nil
	}
	ban := make(map[string]struct{}, len(subtract))
	for _, s := range subtract {
		ban[s] = struct{}{}
	}
	var out []string
	for _, s := range all {
		if _, skip := ban[s]; !skip {
			out = append(out, s)
		}
	}
	return out
}
