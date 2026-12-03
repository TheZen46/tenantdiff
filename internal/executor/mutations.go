// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package executor

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/TheZen46/tenantdiff/internal/align"
	"github.com/TheZen46/tenantdiff/internal/config"
	"github.com/TheZen46/tenantdiff/internal/oracle"
	"github.com/TheZen46/tenantdiff/internal/trace"
)

func validateMutationGuards(opts Options, hasTraceB bool) *oracle.IntegrityError {
	if !hasTraceB {
		return &oracle.IntegrityError{
			Code:    config.ErrCodeMutationsRequireTraceB,
			Message: "--allow-mutations requires Trace_B for Self-Mutation Control Probe on R_B",
		}
	}
	baseURL := strings.TrimSpace(opts.BaseURLOverride)
	if baseURL == "" {
		baseURL = opts.Config.Target.BaseURL
	}
	if !config.IsLoopbackURL(baseURL) && !opts.Config.Target.Ephemeral {
		return &oracle.IntegrityError{
			Code:    config.ErrCodeMutationsUnsafeTarget,
			Message: "--allow-mutations on non-loopback target requires target.ephemeral: true",
		}
	}
	return nil
}

func firstPairedMutation(pairs []align.MutationPair) (align.MutationPair, bool) {
	for _, mp := range pairs {
		if mp.Paired && mp.ReadBack != nil {
			return mp, true
		}
	}
	return align.MutationPair{}, false
}

func firstUnpairedReason(pairs []align.MutationPair) string {
	for _, mp := range pairs {
		if mp.UnpairedReason != "" {
			return mp.UnpairedReason
		}
	}
	return "no-matching-get"
}

func pathDepth(routeTemplate string) int {
	depth := 0
	for _, seg := range strings.Split(strings.TrimSpace(routeTemplate), "/") {
		if seg != "" {
			depth++
		}
	}
	return depth
}

func runMutationPhase(
	ctx context.Context,
	runner *probeRunner,
	opts Options,
	aligned align.Result,
	identityIDs map[string]string,
	indices []int,
	sourceActor string,
	shortCircuit bool,
	recordCanaries func([]string),
	findings []oracle.Finding,
) {
	for _, idx := range indices {
		findings[idx] = runMutationGroup(ctx, runner, opts, aligned.Groups, identityIDs, aligned.Groups[idx], sourceActor, shortCircuit, recordCanaries)
	}
}

func runMutationGroup(
	ctx context.Context,
	runner *probeRunner,
	opts Options,
	allGroups []align.AlignedGroup,
	identityIDs map[string]string,
	g align.AlignedGroup,
	sourceActor string,
	shortCircuit bool,
	recordCanaries func([]string),
) oracle.Finding {
	breaker := runner.breaker
	if ctx.Err() != nil {
		return skippedFinding(g, sourceActor, oracle.StatusSkippedBudget, "budget-exhausted")
	}
	if breaker.Err() != nil {
		return skippedFinding(g, sourceActor, oracle.StatusInconclusive, "auth-broken")
	}
	mp, ok := firstPairedMutation(g.MutationPairs)
	if !ok {
		return skippedFinding(g, sourceActor, oracle.StatusSkippedUnpaired, firstUnpairedReason(g.MutationPairs))
	}

	a1Host, a1CtxHdrs := extractActorHeaders(opts.Config, sourceActor)
	if a1Host == "" {
		a1Host = mp.ReadBack.URL.Host
	}
	readBackVec := align.ProbeVector{
		Method:      http.MethodGet,
		Host:        a1Host,
		EscapedPath: mp.ReadBack.URL.EscapedPath,
		RawQuery:    mp.ReadBack.URL.RawQuery,
		Headers:     a1CtxHdrs,
	}
	sBefore := runner.probe(ctx, sourceActor, readBackVec)
	_ = breaker.RecordOutcome(ctx, sourceActor, sBefore.StatusCode, sBefore.Location, sBefore.ContentType, sBefore.RawBody)
	if ctx.Err() != nil && sBefore.TransportError != "" {
		return skippedFinding(g, sourceActor, oracle.StatusSkippedBudget, "budget-exhausted")
	}
	if len(sBefore.Leaves) > 0 && opts.Config != nil {
		hitNames, _ := oracle.MatchCanaries(sBefore.Leaves, opts.Config.Canaries[sourceActor], sourceActor, true, nil)
		recordCanaries(hitNames)
	}
	if sBefore.TransportError != "" || sBefore.StatusCode < 200 || sBefore.StatusCode > 299 ||
		oracle.IsHTMLLoginWall(sBefore.ContentType, sBefore.RawBody) || len(sBefore.Leaves) == 0 {
		return oracle.EvaluateMutation(oracle.MutationEvalInput{
			Group:       g,
			SourceActor: sourceActor,
			Vector:      readBackVec,
			SBefore:     sBefore,
			Probe:       oracle.ProbeSnapshot{TransportError: "s-before-dead-or-empty"},
			Config:      opts.Config,
			Baseline:    opts.Baseline,
		})
	}

	var matchedBBody json.RawMessage
	if g.MatchedB != nil {
		matchedBBody = g.MatchedB.ReqBody
	}
	writeCanary := ""
	if opts.Config != nil {
		writeCanary = opts.Config.Target.WriteCanary
	}
	var payload oracle.MutationPayload
	var hasStdPayload bool
	var sBefore2 *oracle.ProbeSnapshot
	if mp.IsSubAction {
		payload = oracle.BuildSubActionPayload(mp.Mutation.ReqBody)
		hasStdPayload = true
		snap2 := runner.probe(ctx, sourceActor, readBackVec)
		_ = breaker.RecordOutcome(ctx, sourceActor, snap2.StatusCode, snap2.Location, snap2.ContentType, snap2.RawBody)
		if snap2.TransportError == "" && snap2.StatusCode >= 200 && snap2.StatusCode <= 299 {
			sBefore2 = &snap2
		}
	} else {
		payload, hasStdPayload = oracle.BuildMutationPayload(g.Method, sBefore, mp.Mutation.ReqBody, matchedBBody, writeCanary)
	}

	asyncTimeout := opts.AsyncWait
	if asyncTimeout <= 0 {
		asyncTimeout = defaultAsyncWait
	}

	var best *oracle.Finding
	fkCheckedActor := make(map[string]bool)
	for _, vec := range g.Vectors {
		if ctx.Err() != nil {
			return pickBestOr(best, skippedFinding(g, sourceActor, oracle.StatusSkippedBudget, "budget-exhausted"))
		}
		if vec.ProbeActor != "anonymous" && breaker.Err() != nil {
			f := skippedFinding(g, sourceActor, oracle.StatusInconclusive, "auth-broken")
			f.ProbeActor = vec.ProbeActor
			best = chooseHigherFinding(best, f)
			continue
		}

		if hasStdPayload {
			finding, stopped := executeStandardMutationVector(ctx, runner, opts, allGroups, g, sourceActor, readBackVec, sBefore, sBefore2, payload, vec, mp.IsSubAction, writeCanary, asyncTimeout)
			if stopped {
				return pickBestOr(best, finding)
			}
			best = chooseHigherFinding(best, finding)
			if finding.Status == oracle.StatusConfirmed && shortCircuit {
				return finding
			}
		}

		if (g.Method == http.MethodPut || g.Method == http.MethodPatch || (g.Method == http.MethodPost && mp.IsSubAction)) &&
			vec.ProbeActor != "anonymous" && vec.ContextMode == align.ContextNative && !fkCheckedActor[vec.ProbeActor] &&
			ctx.Err() == nil && breaker.Err() == nil {
			fkCheckedActor[vec.ProbeActor] = true
			if fkFinding, ran := runFKInjectionCheck(ctx, runner, opts, allGroups, g, identityIDs, sourceActor, sBefore, vec, writeCanary, asyncTimeout); ran {
				best = chooseHigherFinding(best, fkFinding)
				if fkFinding.Status == oracle.StatusConfirmed {
					return fkFinding
				}
			}
		}
	}

	if best != nil {
		return *best
	}
	if !hasStdPayload {
		return skippedFinding(g, sourceActor, oracle.StatusSkippedUnpaired, "UNVERIFIABLE_MUTATION")
	}
	return skippedFinding(g, sourceActor, oracle.StatusPass, "no-probes-needed")
}

func executeStandardMutationVector(
	ctx context.Context,
	runner *probeRunner,
	opts Options,
	allGroups []align.AlignedGroup,
	g align.AlignedGroup,
	sourceActor string,
	readBackVec align.ProbeVector,
	sBefore oracle.ProbeSnapshot,
	sBefore2 *oracle.ProbeSnapshot,
	payload oracle.MutationPayload,
	vec align.ProbeVector,
	isSubAction bool,
	writeCanary string,
	asyncWait time.Duration,
) (oracle.Finding, bool) {
	breaker := runner.breaker
	var extraHdrs map[string]string
	if sBefore.ETag != "" {
		extraHdrs = map[string]string{"If-Match": sBefore.ETag}
	}
	ct := ""
	if len(payload.Body) > 0 {
		ct = "application/json"
	}
	pSnap := runner.doHTTP(ctx, vec.ProbeActor, vec, payload.Body, ct, extraHdrs)
	if vec.ProbeActor != "anonymous" {
		_ = breaker.RecordOutcome(ctx, vec.ProbeActor, pSnap.StatusCode, pSnap.Location, pSnap.ContentType, pSnap.RawBody)
	}
	if ctx.Err() != nil && pSnap.TransportError != "" {
		return skippedFinding(g, sourceActor, oracle.StatusSkippedBudget, "budget-exhausted"), true
	}

	baseInput := oracle.MutationEvalInput{
		Group:       g,
		SourceActor: sourceActor,
		ProbeActor:  vec.ProbeActor,
		Vector:      vec,
		SBefore:     sBefore,
		SBefore2:    sBefore2,
		Probe:       pSnap,
		IsSubAction: isSubAction,
		TargetField: payload.TargetField,
		BeforeValue: payload.BeforeValue,
		TargetValue: payload.TargetValue,
		Config:      opts.Config,
		Baseline:    opts.Baseline,
	}

	if vec.ProbeActor != "anonymous" && (pSnap.StatusCode == 403 || pSnap.StatusCode == 419 || pSnap.StatusCode == 400 || pSnap.StatusCode == 422) {
		ctrlSnap, ctrlAttempted := runSelfMutationControlProbe(ctx, runner, opts, g, vec.ProbeActor, allGroups, writeCanary)
		baseInput.ControlProbeRB = ctrlSnap
		baseInput.ControlProbeAttempted = ctrlAttempted
		return oracle.EvaluateMutation(baseInput), false
	}

	if pSnap.StatusCode == http.StatusAccepted {
		finding := pollAsyncReadback(ctx, asyncWait, func(exhausted bool) oracle.Finding {
			in := baseInput
			if exhausted {
				in.AsyncExhausted = true
				return oracle.EvaluateMutation(in)
			}
			snap := runner.probe(ctx, sourceActor, readBackVec)
			_ = breaker.RecordOutcome(ctx, sourceActor, snap.StatusCode, snap.Location, snap.ContentType, snap.RawBody)
			in.SAfter = &snap
			return oracle.EvaluateMutation(in)
		})
		return finding, false
	}

	if pSnap.StatusCode >= 200 && pSnap.StatusCode <= 299 && !oracle.IsHTMLLoginWall(pSnap.ContentType, pSnap.RawBody) {
		snap := runner.probe(ctx, sourceActor, readBackVec)
		_ = breaker.RecordOutcome(ctx, sourceActor, snap.StatusCode, snap.Location, snap.ContentType, snap.RawBody)
		baseInput.SAfter = &snap
	}
	return oracle.EvaluateMutation(baseInput), false
}

func runFKInjectionCheck(
	ctx context.Context,
	runner *probeRunner,
	opts Options,
	allGroups []align.AlignedGroup,
	g align.AlignedGroup,
	identityIDs map[string]string,
	sourceActor string,
	sBeforeA oracle.ProbeSnapshot,
	vec align.ProbeVector,
	writeCanary string,
	asyncWait time.Duration,
) (oracle.Finding, bool) {
	breaker := runner.breaker
	ctrlMethod, mutRec, getRec := resolveRBControlTarget(g, vec.ProbeActor, allGroups, opts.TraceB)
	if ctrlMethod == "" || mutRec == nil {
		return oracle.Finding{}, false
	}
	bHost, bHdrs := extractActorHeaders(opts.Config, vec.ProbeActor)
	if bHost == "" {
		bHost = mutRec.URL.Host
	}
	getURL := mutRec.URL
	if getRec != nil {
		getURL = getRec.URL
	}
	readBVec := align.ProbeVector{
		Method:      http.MethodGet,
		Host:        bHost,
		EscapedPath: getURL.EscapedPath,
		RawQuery:    getURL.RawQuery,
		Headers:     bHdrs,
	}
	sBeforeB := runner.probe(ctx, vec.ProbeActor, readBVec)
	if sBeforeB.TransportError != "" || sBeforeB.StatusCode < 200 || sBeforeB.StatusCode > 299 || len(sBeforeB.Leaves) == 0 {
		return oracle.Finding{}, false
	}

	fkPayload, ok := oracle.BuildFKInjectionPayload(oracle.FKInjectionBuildInput{
		Method:          ctrlMethod,
		SourceActor:     sourceActor,
		ProbeActor:      vec.ProbeActor,
		SBeforeA:        &sBeforeA,
		SBeforeB:        sBeforeB,
		MatchedBReqBody: mutRec.ReqBody,
		IdentityIDs:     identityIDs,
		Config:          opts.Config,
	})
	if !ok {
		return oracle.Finding{}, false
	}

	aHost, aHdrs := extractActorHeaders(opts.Config, sourceActor)
	if aHost == "" {
		aHost = getURL.Host
	}
	readRBAsAVec := align.ProbeVector{
		Method:      http.MethodGet,
		Host:        aHost,
		EscapedPath: getURL.EscapedPath,
		RawQuery:    getURL.RawQuery,
		Headers:     aHdrs,
	}
	sBeforeAOnRB := runner.probe(ctx, sourceActor, readRBAsAVec)

	var extraHdrs map[string]string
	if sBeforeB.ETag != "" {
		extraHdrs = map[string]string{"If-Match": sBeforeB.ETag}
	}
	mutVec := align.ProbeVector{
		Kind:        vec.Kind,
		ContextMode: vec.ContextMode,
		ProbeActor:  vec.ProbeActor,
		Method:      ctrlMethod,
		Host:        bHost,
		EscapedPath: mutRec.URL.EscapedPath,
		RawQuery:    mutRec.URL.RawQuery,
		Headers:     bHdrs,
	}
	pSnap := runner.doHTTP(ctx, vec.ProbeActor, mutVec, fkPayload.Body, "application/json", extraHdrs)
	_ = breaker.RecordOutcome(ctx, vec.ProbeActor, pSnap.StatusCode, pSnap.Location, pSnap.ContentType, pSnap.RawBody)

	evalIn := oracle.FKInjectionEvalInput{
		Group:         g,
		SourceActor:   sourceActor,
		ProbeActor:    vec.ProbeActor,
		Vector:        mutVec,
		SBeforeB:      sBeforeB,
		SBeforeAOnRB:  &sBeforeAOnRB,
		Probe:         pSnap,
		FKField:       fkPayload.ReadPath,
		BeforeValue:   fkPayload.BeforeValue,
		InjectedValue: fkPayload.InjectedValue,
		Config:        opts.Config,
		Baseline:      opts.Baseline,
	}

	if pSnap.StatusCode == 403 || pSnap.StatusCode == 419 || pSnap.StatusCode == 400 || pSnap.StatusCode == 422 {
		ctrlSnap, ctrlAttempted := runSelfMutationControlProbe(ctx, runner, opts, g, vec.ProbeActor, allGroups, writeCanary)
		evalIn.ControlProbeRB = ctrlSnap
		evalIn.ControlProbeAttempted = ctrlAttempted
		return oracle.EvaluateFKInjection(evalIn), true
	}

	if pSnap.StatusCode == http.StatusAccepted {
		finding := pollAsyncReadback(ctx, asyncWait, func(exhausted bool) oracle.Finding {
			in := evalIn
			if exhausted {
				in.AsyncExhausted = true
				return oracle.EvaluateFKInjection(in)
			}
			sb := runner.probe(ctx, vec.ProbeActor, readBVec)
			sa := runner.probe(ctx, sourceActor, readRBAsAVec)
			in.SAfterB = &sb
			in.SAfterAOnRB = &sa
			return oracle.EvaluateFKInjection(in)
		})
		return finding, true
	}

	if pSnap.StatusCode >= 200 && pSnap.StatusCode <= 299 && !oracle.IsHTMLLoginWall(pSnap.ContentType, pSnap.RawBody) {
		sb := runner.probe(ctx, vec.ProbeActor, readBVec)
		sa := runner.probe(ctx, sourceActor, readRBAsAVec)
		evalIn.SAfterB = &sb
		evalIn.SAfterAOnRB = &sa
	}
	return oracle.EvaluateFKInjection(evalIn), true
}

// pollAsyncReadback runs bounded exponential-backoff polling (max 3 attempts within asyncWait)
// when an endpoint responds 202 Accepted, stopping immediately on CONFIRMED.
func pollAsyncReadback(ctx context.Context, asyncWait time.Duration, evalStep func(exhausted bool) oracle.Finding) oracle.Finding {
	if asyncWait <= 0 {
		return evalStep(true)
	}
	deadline := time.Now().Add(asyncWait)
	delay := 100 * time.Millisecond
	for attempt := 0; attempt < 3; attempt++ {
		rem := time.Until(deadline)
		if rem <= 0 || ctx.Err() != nil {
			break
		}
		wait := min(delay, rem)
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return evalStep(true)
		case <-timer.C:
		}
		f := evalStep(false)
		if f.Status == oracle.StatusConfirmed {
			return f
		}
		delay *= 2
	}
	return evalStep(true)
}

func runSelfMutationControlProbe(
	ctx context.Context,
	runner *probeRunner,
	opts Options,
	g align.AlignedGroup,
	probeActor string,
	allGroups []align.AlignedGroup,
	writeCanary string,
) (*oracle.ProbeSnapshot, bool) {
	breaker := runner.breaker
	ctrlMethod, mutRec, getRec := resolveRBControlTarget(g, probeActor, allGroups, opts.TraceB)
	if ctrlMethod == "" || mutRec == nil {
		return nil, false
	}

	bHost, bHdrs := extractActorHeaders(opts.Config, probeActor)
	if bHost == "" {
		bHost = mutRec.URL.Host
	}

	getURL := mutRec.URL
	if getRec != nil {
		getURL = getRec.URL
	}
	sBeforeB := runner.probe(ctx, probeActor, align.ProbeVector{
		Method:      http.MethodGet,
		Host:        bHost,
		EscapedPath: getURL.EscapedPath,
		RawQuery:    getURL.RawQuery,
		Headers:     bHdrs,
	})
	if sBeforeB.TransportError != "" || sBeforeB.StatusCode < 200 || sBeforeB.StatusCode > 299 {
		return &sBeforeB, true
	}

	var body []byte
	var contentType string
	if isSubActionGroup(g) {
		body = oracle.BuildSubActionPayload(mutRec.ReqBody).Body
		if len(body) > 0 {
			contentType = "application/json"
		}
	} else {
		payload, ok := oracle.BuildMutationPayload(ctrlMethod, sBeforeB, mutRec.ReqBody, nil, writeCanary)
		body = payload.Body
		contentType = "application/json"
		if !ok {
			if len(mutRec.ReqBody) == 0 {
				return &oracle.ProbeSnapshot{TransportError: "unverifiable-rb-control"}, true
			}
			body = mutRec.ReqBody
		}
	}

	var extraHdrs map[string]string
	if sBeforeB.ETag != "" {
		extraHdrs = map[string]string{"If-Match": sBeforeB.ETag}
	}
	snap := runner.doHTTP(ctx, probeActor, align.ProbeVector{
		Method:      ctrlMethod,
		Host:        bHost,
		EscapedPath: mutRec.URL.EscapedPath,
		RawQuery:    mutRec.URL.RawQuery,
		Headers:     bHdrs,
	}, body, contentType, extraHdrs)
	_ = breaker.RecordOutcome(ctx, probeActor, snap.StatusCode, snap.Location, snap.ContentType, snap.RawBody)
	return &snap, true
}

func isSubActionGroup(g align.AlignedGroup) bool {
	for _, mp := range g.MutationPairs {
		if mp.Paired && mp.IsSubAction {
			return true
		}
	}
	return false
}

func resolveRBControlTarget(
	g align.AlignedGroup,
	probeActor string,
	allGroups []align.AlignedGroup,
	traceB []trace.Record,
) (string, *trace.Record, *trace.Record) {
	if g.Method != http.MethodDelete {
		if g.MatchedB != nil && g.MatchedB.Actor == probeActor {
			getRec := findMatchingGETForMutation(traceB, probeActor, g.MatchedB.URL.NormalizedPathNoTrailing)
			return g.Method, g.MatchedB, getRec
		}
		for _, og := range allGroups {
			if og.Method == http.MethodGet && og.RouteTemplate == g.RouteTemplate && og.MatchedB != nil && og.MatchedB.Actor == probeActor {
				rec := *og.MatchedB
				rec.ReqBody = nil
				return g.Method, &rec, og.MatchedB
			}
		}
		return "", nil, nil
	}

	var fallback *trace.Record
	for i := range traceB {
		r := &traceB[i]
		if r.Actor != probeActor || (r.Method != http.MethodPatch && r.Method != http.MethodPut) {
			continue
		}
		for _, og := range allGroups {
			if og.RouteTemplate == g.RouteTemplate && og.MatchedB != nil && og.MatchedB.URL.NormalizedPathNoTrailing == r.URL.NormalizedPathNoTrailing {
				return r.Method, r, findMatchingGETForMutation(traceB, probeActor, r.URL.NormalizedPathNoTrailing)
			}
		}
		if fallback == nil {
			fallback = r
		}
	}
	if fallback != nil {
		return fallback.Method, fallback, findMatchingGETForMutation(traceB, probeActor, fallback.URL.NormalizedPathNoTrailing)
	}
	return "", nil, nil
}

func findMatchingGETForMutation(records []trace.Record, actor, normPath string) *trace.Record {
	if rec := findMatchingGETInTrace(records, actor, normPath); rec != nil {
		return rec
	}
	if idx := strings.LastIndexByte(normPath, '/'); idx > 0 {
		return findMatchingGETInTrace(records, actor, normPath[:idx])
	}
	return nil
}

func findMatchingGETInTrace(records []trace.Record, actor, normPath string) *trace.Record {
	for i := range records {
		r := &records[i]
		if r.Actor == actor && r.Method == http.MethodGet && r.URL.NormalizedPathNoTrailing == normPath {
			return r
		}
	}
	return nil
}
