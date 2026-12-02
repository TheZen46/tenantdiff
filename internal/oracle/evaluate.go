// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package oracle

import (
	"bytes"
	"fmt"
	"sort"
	"strings"

	"github.com/TheZen46/tenantdiff/internal/align"
	"github.com/TheZen46/tenantdiff/internal/config"
	"github.com/TheZen46/tenantdiff/internal/trace"
)

// EvaluateProbe applies the deterministic Stage 0/1/2 Read-Only oracle to one probe response.
func EvaluateProbe(in ProbeEvalInput) Finding {
	base := newBaseFinding(in)

	// Stage 0: Owner liveness check (P_A1 must be live 2xx informative JSON).
	if in.A1.TransportError != "" || in.A1.StatusCode < 200 || in.A1.StatusCode > 299 ||
		IsHTMLLoginWall(in.A1.ContentType, in.A1.RawBody) {
		base.Status = StatusInconclusive
		base.Evidence.Reason = "a1-dead-or-empty"
		return base
	}
	if len(in.A1.Leaves) == 0 {
		if isStructurallyEmptyJSON(in.A1) {
			base.Status = StatusSkippedEmpty
			base.Evidence.Reason = "a1-empty-json"
			return base
		}
		base.Status = StatusInconclusive
		base.Evidence.Reason = "a1-dead-or-empty"
		return base
	}

	// Stage 1: Probe transport/infra errors -> INCONCLUSIVE; explicit denies & auth walls -> PASS.
	p := in.Probe
	if p.TransportError != "" || p.StatusCode == 429 || p.StatusCode >= 500 || p.StatusCode < 100 {
		base.Status = StatusInconclusive
		base.Evidence.Reason = "probe-infra-or-timeout"
		return base
	}
	if p.StatusCode == 401 || p.StatusCode == 403 || p.StatusCode == 404 || p.StatusCode == 410 {
		base.Status = StatusPass
		base.Evidence.Reason = fmt.Sprintf("explicit-deny-%d", p.StatusCode)
		return base
	}
	if IsLoginRedirect(p.StatusCode, p.Location) || (p.StatusCode >= 300 && p.StatusCode < 400) {
		base.Status = StatusPass
		base.Evidence.Reason = "auth-wall-redirect"
		return base
	}
	if p.StatusCode < 200 || p.StatusCode > 299 {
		base.Status = StatusInconclusive
		base.Evidence.Reason = fmt.Sprintf("unexpected-status-%d", p.StatusCode)
		return base
	}
	if IsHTMLLoginWall(p.ContentType, p.RawBody) {
		base.Status = StatusPass
		base.Evidence.Reason = "auth-wall-html"
		return base
	}
	if !isJSONPayload(p) {
		base.Status = StatusSkippedPolicy
		base.Evidence.Reason = "non-json-payload"
		return base
	}

	inputTokens := ExtractInputTokens(in.Vector, in.Probe.RequestTokens)
	allowAdmin := isAdminProbeEligible(in)
	a1CanaryNames, _ := MatchCanaries(in.A1.Leaves, actorCanaries(in.Config, in.SourceActor), in.SourceActor, allowAdmin, nil)
	probeCanaryNames, canaryFields := MatchCanaries(p.Leaves, actorCanaries(in.Config, in.SourceActor), in.SourceActor, allowAdmin, inputTokens)
	confirmedCanaries := intersectStrings(a1CanaryNames, probeCanaryNames)

	// Rule C1 (Canary Hit) always has precedence over soft-empty/escalation filters.
	if len(confirmedCanaries) > 0 {
		rule := inferLeakRuleID(in, canaryFields, nil, nil, false)
		return applyBaseline(in, base, StatusConfirmed, rule, BasisCanaryC1, "canary-hit", canaryFields, confirmedCanaries, len(confirmedCanaries), 0, false)
	}

	// Stage 1 pre-semantic denials when no canary leaked.
	var pathVol map[string]struct{}
	if in.A2 != nil {
		pathVol = BuildVolatilityMask(in.A1.Leaves, in.A2.Leaves)
	}
	if in.Neg != nil && in.Neg.StatusCode >= 200 && in.Neg.StatusCode <= 299 && snapshotsStableEqual(p, *in.Neg, pathVol) {
		base.Status = StatusPass
		base.Evidence.Reason = "soft-deny-pneg"
		return base
	}
	if IsSoftErrorResponse(in.A1, p) {
		base.Status = StatusPass
		base.Evidence.Reason = "soft-deny"
		return base
	}
	if in.A1.ItemCount >= 1 && p.HasCollection && p.ItemCount == 0 {
		if leakPaths := detectTotalCountLeak(in.A1, p, in.BOwn); len(leakPaths) > 0 {
			return applyBaseline(in, base, StatusSuspected, inferBaseRule(in), "", "total-count-metadata-leak", leakPaths, nil, 0, len(leakPaths), true)
		}
		base.Status = StatusPass
		base.Evidence.Reason = "scoped-empty"
		return base
	}

	// Fast-path: ambiguous 2xx JSON without Canary Hit requires lazy escalation (A2 / BOwn / P_Neg).
	if !in.Group.IsAdminOnly && in.A2 == nil && in.BOwn == nil && in.Neg == nil {
		base.Status = StatusSuspected
		base.Evidence.Reason = "needs-lazy-escalation"
		base.NeedsEscalation = true
		return base
	}

	return evaluateEscalated(in, base, pathVol, inputTokens)
}

func evaluateEscalated(in ProbeEvalInput, base Finding, pathVol map[string]struct{}, inputTokens map[string]struct{}) Finding {
	p := in.Probe
	var sharedEnv, sharedItem map[leafKey]struct{}
	var hasItemBaseline bool
	if in.BOwn != nil && in.BOwn.StatusCode >= 200 && in.BOwn.StatusCode <= 299 && !IsHTMLLoginWall(in.BOwn.ContentType, in.BOwn.RawBody) {
		sharedEnv, sharedItem, hasItemBaseline = BuildSharedSets(in.A1, *in.BOwn, pathVol)
	}
	var negSet map[leafKey]struct{}
	if in.Neg != nil && in.Neg.StatusCode >= 200 && in.Neg.StatusCode <= 299 {
		negSet = stableLeafSet(in.Neg.Leaves, pathVol)
	}

	// Subtract volatile, shared, negative, pagination, input-echo, and Trace_B values.
	a1Stable := stableLeafSet(in.A1.Leaves, pathVol)
	probeStable := stableLeafSet(p.Leaves, pathVol)

	var overlapFields []string
	var strongFields []string
	var weakFields []string
	uniqueIDCount := 0
	proseDowngraded := false

	for _, k := range overlapKeysSorted(a1Stable, probeStable) {
		if _, inSharedEnv := sharedEnv[k]; inSharedEnv {
			continue
		}
		if _, inSharedItem := sharedItem[k]; inSharedItem {
			continue
		}
		if _, inNeg := negSet[k]; inNeg {
			continue
		}
		if IsPaginationPath(k.path) {
			continue
		}
		if _, echoed := inputTokens[k.val]; echoed {
			continue
		}
		if _, inTraceB := in.TraceBValues[k.val]; inTraceB && k.typ == trace.LeafString {
			continue
		}
		overlapFields = append(overlapFields, k.path)
		if strings.Contains(k.path, "[*]") && !hasItemBaseline && in.BOwn != nil {
			weakFields = append(weakFields, k.path)
			continue
		}
		strong, uniq, prose := ClassifyAtomicEntropy(trace.JSONLeaf{Path: k.path, Type: k.typ, Value: k.val})
		if prose {
			proseDowngraded = true
			weakFields = append(weakFields, k.path)
			continue
		}
		if strong {
			strongFields = append(strongFields, k.path)
			if uniq {
				uniqueIDCount++
			}
		} else {
			weakFields = append(weakFields, k.path)
		}
	}

	// Check OWN_RESOURCE_COLLISION on authenticated probes before promoting C2/C3.
	if in.ProbeActor != "anonymous" && in.BOwn != nil && in.BOwn.StatusCode >= 200 && in.BOwn.StatusCode <= 299 {
		bCanaries, _ := MatchCanaries(p.Leaves, actorCanaries(in.Config, in.ProbeActor), in.ProbeActor, true, inputTokens)
		hasExclusiveB := len(bCanaries) > 0 || hasExclusiveBOwnData(p, in.A1, *in.BOwn, pathVol) ||
			(snapshotsStableEqual(p, *in.BOwn, pathVol) && !snapshotsStableEqual(in.A1, *in.BOwn, pathVol))
		if hasExclusiveB && len(strongFields) == 0 {
			base.Status = StatusPass
			base.Evidence.Reason = "own-resource-collision"
			return base
		}
		if snapshotsStableEqual(in.A1, *in.BOwn, pathVol) && snapshotsStableEqual(p, in.A1, pathVol) && len(strongFields) == 0 {
			base.Status = StatusPass
			base.Evidence.Reason = "shared-identical-payload"
			return base
		}
	}

	// Rule C3: Declared admin_only BFLA accessible with non-empty non-error JSON payload.
	if in.Group.IsAdminOnly && in.ProbeActor != in.SourceActor && len(p.Leaves) > 0 {
		allFields := sortedUniqueLeafPaths(p.Leaves, pathVol)
		return applyBaseline(in, base, StatusConfirmed, RuleBFLAAction, BasisAdminOnlyBFLAC3, "admin-only-bfla", allFields, nil, len(strongFields), len(weakFields), false)
	}

	// Rule C2: Twin-verified exclusive transfer (requires live 2xx BOwn and non-A-only lane or P_Anon with peer BOwn).
	canPromoteC2 := in.BOwn != nil && in.BOwn.StatusCode >= 200 && in.BOwn.StatusCode <= 299 &&
		(in.Group.Lane != align.LaneAOnlyBFLA || in.ProbeActor == "anonymous") &&
		!snapshotsStableEqual(p, *in.BOwn, pathVol)

	if canPromoteC2 && (uniqueIDCount >= 1 || len(strongFields) >= 2) {
		leaked := dedupeSorted(strongFields)
		rule := inferLeakRuleID(in, leaked, sharedEnv, sharedItem, true)
		return applyBaseline(in, base, StatusConfirmed, rule, BasisExclusiveTransferC2, "twin-verified-exclusive-transfer", leaked, nil, len(strongFields), len(weakFields), false)
	}

	if proseDowngraded || len(strongFields) > 0 || len(weakFields) > 0 || len(overlapFields) > 0 {
		reason := "weak-overlap-only"
		if proseDowngraded {
			reason = "c2-prose-downgraded"
		} else if len(strongFields) > 0 && !canPromoteC2 {
			reason = "lane3-no-canary"
		}
		leaked := dedupeSorted(append(append([]string(nil), strongFields...), weakFields...))
		if len(leaked) == 0 {
			leaked = dedupeSorted(overlapFields)
		}
		return applyBaseline(in, base, StatusSuspected, inferLeakRuleID(in, leaked, sharedEnv, sharedItem, false), "", reason, leaked, nil, len(strongFields), len(weakFields), false)
	}

	base.Status = StatusPass
	base.Evidence.Reason = "no-exclusive-overlap"
	return base
}

func hasExclusiveBOwnData(probe, a1, bOwn ProbeSnapshot, pathVol map[string]struct{}) bool {
	aSet := stableLeafSet(a1.Leaves, pathVol)
	bSet := stableLeafSet(bOwn.Leaves, pathVol)
	for k := range stableLeafSet(probe.Leaves, pathVol) {
		if _, inB := bSet[k]; !inB {
			continue
		}
		if _, inA := aSet[k]; inA {
			continue
		}
		if strong, _, _ := ClassifyAtomicEntropy(trace.JSONLeaf{Path: k.path, Type: k.typ, Value: k.val}); strong {
			return true
		}
	}
	return false
}

// FinalizeRun evaluates the 3-branch Canary Audit, 100% CoverageBalance, unverified_ratio, and exit precedence (1 > 2 > 0).
func FinalizeRun(in FinalizeInput) RunResult {
	bal := CoverageBalance{TotalUniqueRoutes: len(in.Findings)}
	for _, f := range in.Findings {
		switch f.Status {
		case StatusConfirmed:
			bal.Confirmed++
		case StatusSuspected:
			bal.Suspected++
		case StatusPass:
			bal.Pass++
		case StatusBaselined:
			bal.Baselined++
		case StatusInconclusive:
			bal.Inconclusive++
		case StatusSkippedBudget:
			bal.SkippedBudget++
		case StatusSkippedEmpty:
			bal.SkippedEmpty++
		case StatusSkippedUnpaired:
			bal.SkippedUnpaired++
		case StatusSkippedPolicy:
			bal.SkippedPolicy++
		}
	}
	bal.Evaluated = bal.Pass + bal.Confirmed + bal.Suspected + bal.Baselined
	denom := bal.Evaluated + bal.Inconclusive + bal.SkippedBudget
	if denom > 0 {
		bal.UnverifiedRatio = float64(bal.Inconclusive+bal.SkippedBudget) / float64(denom)
	}

	audit := evaluateCanaryAudit(in.Config, in.HasTraceB, in.MatchedCanaries)
	errs := append([]IntegrityError(nil), in.PrecheckErrors...)
	if !audit.Passed {
		errs = append(errs, IntegrityError{Code: audit.FailureCode, Message: audit.FailureMessage})
	}
	if bal.Evaluated == 0 && len(errs) == 0 {
		errs = append(errs, IntegrityError{Code: "ZERO_EVALUATED_ENDPOINTS", Message: "zero endpoints evaluated (E_eval == 0)"})
	}
	maxRatio := config.DefaultMaxInconclusiveRatio
	if in.Config != nil {
		maxRatio = in.Config.EffectiveMaxInconclusiveRatio()
	}
	if bal.UnverifiedRatio > maxRatio {
		errs = append(errs, IntegrityError{
			Code:    "UNVERIFIED_RATIO_EXCEEDED",
			Message: fmt.Sprintf("unverified_ratio %.2f%% exceeds max_inconclusive_ratio %.2f%%", bal.UnverifiedRatio*100, maxRatio*100),
		})
	}

	exitCode, verdict, degraded := 0, "PASS", false
	if bal.Confirmed >= 1 {
		exitCode = 1
		verdict = "FAIL"
		degraded = len(errs) > 0
	} else if len(errs) > 0 {
		exitCode = 2
		verdict = "INTEGRITY_ERROR"
		degraded = true
	}

	return RunResult{
		ExitCode:        exitCode,
		Verdict:         verdict,
		Degraded:        degraded,
		IntegrityErrors: errs,
		Findings:        in.Findings,
		Balance:         bal,
		CanaryAudit:     audit,
		DurationMs:      in.DurationMs,
	}
}

func evaluateCanaryAudit(cfg *config.Config, hasTraceB bool, matched map[string]struct{}) CanaryAuditResult {
	if cfg == nil {
		return CanaryAuditResult{Passed: false, FailureCode: "CONFIG_REQUIRED", FailureMessage: "config is required"}
	}
	var declaredNames, matchedNames, missingNames []string
	actorIDs := make([]string, 0, len(cfg.Canaries))
	for id := range cfg.Canaries {
		actorIDs = append(actorIDs, id)
	}
	sort.Strings(actorIDs)
	for _, id := range actorIDs {
		for idx, c := range cfg.Canaries[id] {
			name := CanaryLogicalName(id, idx, c)
			declaredNames = append(declaredNames, name)
			if _, ok := matched[name]; ok {
				matchedNames = append(matchedNames, name)
			} else {
				missingNames = append(missingNames, name)
			}
		}
	}

	res := CanaryAuditResult{
		DeclaredCount: len(declaredNames),
		MatchedCount:  len(matchedNames),
		MatchedNames:  matchedNames,
		MissingNames:  missingNames,
		Passed:        true,
	}
	switch {
	case len(declaredNames) >= 1 && len(matchedNames) == 0:
		res.Passed = false
		res.FailureCode = "CANARY_AUDIT_FAILED"
		res.FailureMessage = fmt.Sprintf("0/%d declared canaries observed in live A1 responses", len(declaredNames))
	case len(declaredNames) == 0 && !hasTraceB:
		res.Passed = false
		res.FailureCode = config.ErrCodeInsufficientOracleInput
		res.FailureMessage = "neither declared canaries nor Trace_B present"
	}
	return res
}

func newBaseFinding(in ProbeEvalInput) Finding {
	sanitizedURL := in.Vector.EscapedPath
	if in.Vector.RawQuery != "" {
		sanitizedURL += "?" + in.Vector.RawQuery
	}
	cleanURL, _ := trace.RedactRawURL(sanitizedURL)
	cleanPath, cleanQuery := cleanURL, ""
	if qIdx := strings.IndexByte(cleanURL, '?'); qIdx >= 0 {
		cleanPath = cleanURL[:qIdx]
		cleanQuery = cleanURL[qIdx+1:]
	}
	var testName string
	if len(in.Group.Representatives) > 0 {
		testName = in.Group.Representatives[0].TestName
	}
	return Finding{
		Method:        in.Group.Method,
		RouteTemplate: in.Group.RouteTemplate,
		Lane:          in.Group.Lane,
		SourceActor:   in.SourceActor,
		ProbeActor:    in.ProbeActor,
		TestName:      testName,
		Evidence: SanitizedEvidence{
			ProbeStatusCode:  in.Probe.StatusCode,
			A1StatusCode:     in.A1.StatusCode,
			SanitizedMethod:  in.Group.Method,
			SanitizedHost:    in.Vector.Host,
			SanitizedPath:    cleanPath,
			SanitizedQuery:   cleanQuery,
			ProbeContextMode: in.Vector.ContextMode,
			VectorKind:       in.Vector.Kind,
			SwappedSlots:     append([]string(nil), in.Vector.Swapped...),
		},
	}
}

func applyBaseline(in ProbeEvalInput, f Finding, status Status, rule RuleID, basis ConfirmBasis, reason string, leakedFields, canaryNames []string, strongCnt, weakCnt int, totalCountLeak bool) Finding {
	fields := dedupeSorted(leakedFields)
	if fields == nil {
		fields = []string{}
	}
	fp := config.ComputeBaselineFingerprint(string(rule), f.Method, f.RouteTemplate, f.SourceActor, f.ProbeActor, string(f.Evidence.ProbeContextMode), fields)
	f.Status = status
	f.RuleID = rule
	f.Fingerprint = fp
	f.Evidence.RuleID = rule
	f.Evidence.ConfirmBasis = basis
	f.Evidence.Reason = reason
	f.Evidence.LeakedFields = fields
	f.Evidence.CanaryNames = canaryNames
	f.Evidence.StrongCount = strongCnt
	f.Evidence.WeakCount = weakCnt
	f.Evidence.TotalCountLeak = totalCountLeak
	if in.Baseline != nil {
		if entry, ok := in.Baseline.Lookup(fp); ok {
			f.Status = StatusBaselined
			f.BaselineReason = entry.Reason
		}
	}
	return f
}

func inferBaseRule(in ProbeEvalInput) RuleID {
	if in.ProbeActor == "anonymous" {
		return RuleBOLAUnauth
	}
	if in.Group.IsAdminOnly || isCrossRoleSameTenant(in.Config, in.SourceActor, in.ProbeActor) {
		return RuleBFLAAction
	}
	return RuleBOLARead
}

func inferLeakRuleID(in ProbeEvalInput, leaked []string, sharedEnv, sharedItem map[leafKey]struct{}, haveShared bool) RuleID {
	if in.ProbeActor == "anonymous" {
		return RuleBOLAUnauth
	}
	if in.Group.IsAdminOnly || isCrossRoleSameTenant(in.Config, in.SourceActor, in.ProbeActor) {
		return RuleBFLAAction
	}
	if in.Group.Lane == align.LaneSharedLiteral {
		return RuleBOLAPartialLeak
	}
	if haveShared && len(sharedEnv)+len(sharedItem) > 0 && len(leaked) < len(in.A1.Leaves) {
		return RuleBOLAPartialLeak
	}
	return RuleBOLARead
}

func isCrossRoleSameTenant(cfg *config.Config, srcActor, probeActor string) bool {
	if cfg == nil || srcActor == "" || probeActor == "" {
		return false
	}
	src, ok1 := cfg.Actors[srcActor]
	dst, ok2 := cfg.Actors[probeActor]
	if !ok1 || !ok2 {
		return false
	}
	return src.Tenant == dst.Tenant && src.Role != dst.Role
}

func isAdminProbeEligible(in ProbeEvalInput) bool {
	if in.ProbeActor == "anonymous" || in.Group.IsAdminOnly {
		return true
	}
	if in.Config == nil {
		return false
	}
	return in.Config.Actors[in.ProbeActor].Role != in.Config.Actors[in.SourceActor].Role
}

func actorCanaries(cfg *config.Config, actorID string) []config.Canary {
	if cfg == nil {
		return nil
	}
	return cfg.Canaries[actorID]
}

func isJSONPayload(s ProbeSnapshot) bool {
	if s.ContentType != "" && !trace.IsJSONContentType(s.ContentType) {
		return false
	}
	return len(s.Leaves) > 0 || s.HasCollection
}

// isStructurallyEmptyJSON reports whether a zero-leaf 2xx snapshot is valid empty JSON ([], {}, {"data":[]}).
func isStructurallyEmptyJSON(s ProbeSnapshot) bool {
	if (s.ContentType != "" && !trace.IsJSONContentType(s.ContentType)) || len(s.Leaves) > 0 {
		return false
	}
	trimmed := bytes.TrimSpace(s.RawBody)
	if len(trimmed) == 0 {
		return false
	}
	leaves, err := trace.FlattenJSON(trimmed)
	return err == nil && len(leaves) == 0
}

func detectTotalCountLeak(a1, probe ProbeSnapshot, bOwn *ProbeSnapshot) []string {
	bCounts := make(map[string]string)
	if bOwn != nil {
		for _, l := range bOwn.Leaves {
			if k := lastKeyLower(l.Path); k == "total" || k == "total_count" || k == "totalcount" {
				bCounts[l.Path] = l.Value
			}
		}
	}
	aCounts := make(map[string]string)
	for _, l := range a1.Leaves {
		if k := lastKeyLower(l.Path); k == "total" || k == "total_count" || k == "totalcount" {
			aCounts[l.Path] = l.Value
		}
	}
	var leaked []string
	for _, l := range probe.Leaves {
		k := lastKeyLower(l.Path)
		if (k == "total" || k == "total_count" || k == "totalcount") && l.Value != "0" && l.Value != "" && l.Value != "null" {
			if aVal, ok := aCounts[l.Path]; ok && aVal == l.Value {
				if bVal, hasB := bCounts[l.Path]; !hasB || bVal != l.Value {
					leaked = append(leaked, l.Path)
				}
			}
		}
	}
	return dedupeSorted(leaked)
}

func overlapKeysSorted(a, b map[leafKey]struct{}) []leafKey {
	var out []leafKey
	for k := range a {
		if _, ok := b[k]; ok {
			out = append(out, k)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].path != out[j].path {
			return out[i].path < out[j].path
		}
		if out[i].typ != out[j].typ {
			return out[i].typ < out[j].typ
		}
		return out[i].val < out[j].val
	})
	return out
}

func sortedUniqueLeafPaths(leaves []trace.JSONLeaf, pathVol map[string]struct{}) []string {
	var paths []string
	for _, l := range leaves {
		if _, vol := pathVol[l.Path]; !vol && !IsPaginationPath(l.Path) {
			paths = append(paths, l.Path)
		}
	}
	return dedupeSorted(paths)
}

func intersectStrings(a, b []string) []string {
	setB := make(map[string]struct{}, len(b))
	for _, s := range b {
		setB[s] = struct{}{}
	}
	var out []string
	for _, s := range a {
		if _, ok := setB[s]; ok {
			out = append(out, s)
		}
	}
	return out
}

func dedupeSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
