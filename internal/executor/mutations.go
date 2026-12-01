// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package executor

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/TheZen46/tenantdiff/internal/align"
	"github.com/TheZen46/tenantdiff/internal/auth"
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
	client *http.Client,
	opts Options,
	aligned align.Result,
	indices []int,
	sourceActor string,
	creds map[string]*auth.Credentials,
	breaker *auth.CircuitBreaker,
	shortCircuit bool,
	recordCanaries func([]string),
	findings []oracle.Finding,
) {
	for _, idx := range indices {
		findings[idx] = runMutationGroup(ctx, client, opts, aligned.Groups, aligned.Groups[idx], sourceActor, creds, breaker, shortCircuit, recordCanaries)
	}
}

func runMutationGroup(
	ctx context.Context,
	client *http.Client,
	opts Options,
	allGroups []align.AlignedGroup,
	g align.AlignedGroup,
	sourceActor string,
	creds map[string]*auth.Credentials,
	breaker *auth.CircuitBreaker,
	shortCircuit bool,
	recordCanaries func([]string),
) oracle.Finding {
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
	sBefore := executeProbe(ctx, client, opts.Config, creds[sourceActor], sourceActor, opts.BaseURLOverride, readBackVec)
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
	payload, ok := oracle.BuildMutationPayload(g.Method, sBefore, mp.Mutation.ReqBody, matchedBBody, writeCanary)
	if !ok {
		return skippedFinding(g, sourceActor, oracle.StatusSkippedUnpaired, "UNVERIFIABLE_MUTATION")
	}

	var best *oracle.Finding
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

		var extraHdrs map[string]string
		if sBefore.ETag != "" {
			extraHdrs = map[string]string{"If-Match": sBefore.ETag}
		}
		ct := ""
		if len(payload.Body) > 0 {
			ct = "application/json"
		}
		pSnap := executeHTTPProbe(ctx, client, opts.Config, creds[vec.ProbeActor], vec.ProbeActor, opts.BaseURLOverride, vec, payload.Body, ct, extraHdrs)
		if vec.ProbeActor != "anonymous" {
			_ = breaker.RecordOutcome(ctx, vec.ProbeActor, pSnap.StatusCode, pSnap.Location, pSnap.ContentType, pSnap.RawBody)
		}
		if ctx.Err() != nil && pSnap.TransportError != "" {
			return pickBestOr(best, skippedFinding(g, sourceActor, oracle.StatusSkippedBudget, "budget-exhausted"))
		}

		var ctrlSnap, sAfter *oracle.ProbeSnapshot
		ctrlAttempted := false
		if vec.ProbeActor != "anonymous" && (pSnap.StatusCode == 403 || pSnap.StatusCode == 419 || pSnap.StatusCode == 400 || pSnap.StatusCode == 422) {
			ctrlSnap, ctrlAttempted = runSelfMutationControlProbe(ctx, client, opts, g, vec.ProbeActor, allGroups, creds, breaker, writeCanary)
		} else if pSnap.StatusCode >= 200 && pSnap.StatusCode <= 299 && pSnap.StatusCode != 202 && !oracle.IsHTMLLoginWall(pSnap.ContentType, pSnap.RawBody) {
			snap := executeProbe(ctx, client, opts.Config, creds[sourceActor], sourceActor, opts.BaseURLOverride, readBackVec)
			_ = breaker.RecordOutcome(ctx, sourceActor, snap.StatusCode, snap.Location, snap.ContentType, snap.RawBody)
			sAfter = &snap
		}

		finding := oracle.EvaluateMutation(oracle.MutationEvalInput{
			Group:                 g,
			SourceActor:           sourceActor,
			ProbeActor:            vec.ProbeActor,
			Vector:                vec,
			SBefore:               sBefore,
			Probe:                 pSnap,
			SAfter:                sAfter,
			ControlProbeRB:        ctrlSnap,
			ControlProbeAttempted: ctrlAttempted,
			TargetField:           payload.TargetField,
			BeforeValue:           payload.BeforeValue,
			TargetValue:           payload.TargetValue,
			Config:                opts.Config,
			Baseline:              opts.Baseline,
		})
		best = chooseHigherFinding(best, finding)
		if finding.Status == oracle.StatusConfirmed || (shortCircuit && finding.Status == oracle.StatusConfirmed) {
			return finding
		}
	}

	if best != nil {
		return *best
	}
	return skippedFinding(g, sourceActor, oracle.StatusPass, "no-probes-needed")
}

func runSelfMutationControlProbe(
	ctx context.Context,
	client *http.Client,
	opts Options,
	g align.AlignedGroup,
	probeActor string,
	allGroups []align.AlignedGroup,
	creds map[string]*auth.Credentials,
	breaker *auth.CircuitBreaker,
	writeCanary string,
) (*oracle.ProbeSnapshot, bool) {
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
	sBeforeB := executeProbe(ctx, client, opts.Config, creds[probeActor], probeActor, opts.BaseURLOverride, align.ProbeVector{
		Method:      http.MethodGet,
		Host:        bHost,
		EscapedPath: getURL.EscapedPath,
		RawQuery:    getURL.RawQuery,
		Headers:     bHdrs,
	})
	if sBeforeB.TransportError != "" || sBeforeB.StatusCode < 200 || sBeforeB.StatusCode > 299 {
		return &sBeforeB, true
	}

	payload, ok := oracle.BuildMutationPayload(ctrlMethod, sBeforeB, mutRec.ReqBody, nil, writeCanary)
	body := payload.Body
	if !ok {
		if len(mutRec.ReqBody) == 0 {
			return &oracle.ProbeSnapshot{TransportError: "unverifiable-rb-control"}, true
		}
		body = mutRec.ReqBody
	}

	var extraHdrs map[string]string
	if sBeforeB.ETag != "" {
		extraHdrs = map[string]string{"If-Match": sBeforeB.ETag}
	}
	snap := executeHTTPProbe(ctx, client, opts.Config, creds[probeActor], probeActor, opts.BaseURLOverride, align.ProbeVector{
		Method:      ctrlMethod,
		Host:        bHost,
		EscapedPath: mutRec.URL.EscapedPath,
		RawQuery:    mutRec.URL.RawQuery,
		Headers:     bHdrs,
	}, body, "application/json", extraHdrs)
	_ = breaker.RecordOutcome(ctx, probeActor, snap.StatusCode, snap.Location, snap.ContentType, snap.RawBody)
	return &snap, true
}

func resolveRBControlTarget(
	g align.AlignedGroup,
	probeActor string,
	allGroups []align.AlignedGroup,
	traceB []trace.Record,
) (string, *trace.Record, *trace.Record) {
	if g.Method != http.MethodDelete {
		if g.MatchedB != nil && g.MatchedB.Actor == probeActor {
			return g.Method, g.MatchedB, findMatchingGETInTrace(traceB, probeActor, g.MatchedB.URL.NormalizedPathNoTrailing)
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
				return r.Method, r, findMatchingGETInTrace(traceB, probeActor, r.URL.NormalizedPathNoTrailing)
			}
		}
		if fallback == nil {
			fallback = r
		}
	}
	if fallback != nil {
		return fallback.Method, fallback, findMatchingGETInTrace(traceB, probeActor, fallback.URL.NormalizedPathNoTrailing)
	}
	return "", nil, nil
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
