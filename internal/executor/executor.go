// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package executor

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/TheZen46/tenantdiff/internal/align"
	"github.com/TheZen46/tenantdiff/internal/auth"
	"github.com/TheZen46/tenantdiff/internal/config"
	"github.com/TheZen46/tenantdiff/internal/oracle"
	"github.com/TheZen46/tenantdiff/internal/trace"
)

const (
	defaultWorkers          = 8
	defaultBudget           = 90 * time.Second
	defaultBreakerThreshold = 3
	defaultAsyncWait        = 2 * time.Second
)

// Options configures a Read-Only differential CI/CD execution run.
type Options struct {
	Config              *config.Config
	Baseline            *config.Baseline
	TraceA              []trace.Record
	TraceB              []trace.Record
	Credentials         map[string]*auth.Credentials
	Client              *http.Client
	BaseURLOverride     string
	SourceActor         string
	Profile             string
	ProbeActors         []string
	Workers             int
	Budget              time.Duration
	AsyncWait           time.Duration
	AllowUnverifiedAuth bool
	AllowMutations      bool
	SkipPreflight       bool
	InsecureTLS         bool
	BreakerThreshold    int
	EnvLookup           func(string) (string, bool)
	BaseEnv             []string
}

type groupState struct {
	mu       sync.Mutex
	a2       *oracle.ProbeSnapshot
	bOwn     map[string]*oracle.ProbeSnapshot
	neg      map[string]*oracle.ProbeSnapshot
	hasA2    bool
}

// Run executes Read-Only pre-flight, deterministic alignment, lazy-escalation probes,
// Auth Circuit Breaker checks, Canary Audit, and closed-balance oracle finalization.
func Run(ctx context.Context, opts Options) oracle.RunResult {
	start := time.Now()
	if opts.Config == nil {
		return oracle.FinalizeRun(oracle.FinalizeInput{
			PrecheckErrors: []oracle.IntegrityError{{Code: config.ErrCodeSchemaInvalid, Message: "config is required"}},
		})
	}

	budget := opts.Budget
	if budget <= 0 {
		budget = defaultBudget
	}
	budgetCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	client := opts.Client
	if client == nil {
		client = auth.NewStaticHTTPClient(10*time.Second, opts.InsecureTLS)
		defer client.CloseIdleConnections()
	}
	// Defensive enforcement: never follow redirects or keep cookies across probes.
	client.Jar = nil
	if client.CheckRedirect == nil {
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}

	sourceActor := opts.SourceActor
	if sourceActor == "" && len(opts.TraceA) > 0 {
		sourceActor = opts.TraceA[0].Actor
	}
	hasTraceB := len(opts.TraceB) > 0
	if opts.AllowMutations {
		if guardErr := validateMutationGuards(opts, hasTraceB); guardErr != nil {
			return oracle.FinalizeRun(oracle.FinalizeInput{
				Config:         opts.Config,
				HasTraceB:      hasTraceB,
				PrecheckErrors: []oracle.IntegrityError{*guardErr},
				DurationMs:     time.Since(start).Milliseconds(),
			})
		}
	}

	creds := opts.Credentials
	if creds == nil {
		resolved, err := auth.ResolveAll(budgetCtx, opts.Config, auth.ResolveOptions{
			TargetBaseURL: opts.BaseURLOverride,
			EnvLookup:     opts.EnvLookup,
			BaseEnv:       opts.BaseEnv,
		})
		if err != nil {
			return oracle.FinalizeRun(oracle.FinalizeInput{
				Config:         opts.Config,
				HasTraceB:      hasTraceB,
				PrecheckErrors: []oracle.IntegrityError{integrityFromErr("AUTH_RESOLVE_FAILED", err)},
				DurationMs:     time.Since(start).Milliseconds(),
			})
		}
		creds = resolved
	}
	sm := auth.NewSessionManager(opts.Config, creds, opts.BaseURLOverride, opts.BaseEnv)
	if err := sm.Bootstrap(budgetCtx, client, opts.BaseURLOverride); err != nil {
		return oracle.FinalizeRun(oracle.FinalizeInput{
			Config:         opts.Config,
			HasTraceB:      hasTraceB,
			PrecheckErrors: []oracle.IntegrityError{integrityFromErr("PREFLIGHT_FAILED", err)},
			DurationMs:     time.Since(start).Milliseconds(),
		})
	}

	inferredVerify := inferVerifyURLs(opts.TraceA, opts.TraceB)
	var identityIDs map[string]string
	if !opts.SkipPreflight {
		preflightRep, err := auth.RunPreflight(budgetCtx, auth.PreflightOptions{
			Config:              opts.Config,
			Credentials:         creds,
			SessionManager:      sm,
			Client:              client,
			SourceActor:         sourceActor,
			BaseURLOverride:     opts.BaseURLOverride,
			ProbeActors:         opts.ProbeActors,
			HasTraceB:           hasTraceB,
			AllowUnverifiedAuth: opts.AllowUnverifiedAuth,
			InferredVerifyURLs:  inferredVerify,
		})
		if err != nil {
			return oracle.FinalizeRun(oracle.FinalizeInput{
				Config:         opts.Config,
				HasTraceB:      hasTraceB,
				PrecheckErrors: []oracle.IntegrityError{integrityFromErr("PREFLIGHT_FAILED", err)},
				DurationMs:     time.Since(start).Milliseconds(),
			})
		}
		if preflightRep != nil {
			identityIDs = preflightRep.IdentityIDs
		}
	}

	maxPerTemplate := 1
	if opts.Profile == "nightly-deep" {
		maxPerTemplate = 3
	}
	aligned := align.Align(opts.TraceA, opts.TraceB, align.Options{
		Config:         opts.Config,
		SourceActor:    sourceActor,
		ProbeActors:    opts.ProbeActors,
		MaxPerTemplate: maxPerTemplate,
	})

	traceBVals := make(map[string]struct{})
	for _, rec := range opts.TraceB {
		for _, l := range rec.ResLeaves {
			if l.Type == trace.LeafString && l.Value != "" {
				traceBVals[l.Value] = struct{}{}
			}
		}
	}

	findings := make([]oracle.Finding, len(aligned.Groups))
	var runnableIdx, writeIdx, deleteIdx []int
	for i, g := range aligned.Groups {
		if g.IsSharedPolicy {
			findings[i] = skippedFinding(g, sourceActor, oracle.StatusSkippedPolicy, "shared-endpoint-policy")
			continue
		}
		if g.Method == http.MethodGet {
			runnableIdx = append(runnableIdx, i)
			continue
		}
		if !opts.AllowMutations {
			findings[i] = skippedFinding(g, sourceActor, oracle.StatusSkippedUnpaired, "read-only-profile")
			continue
		}
		if g.Method == http.MethodPut || g.Method == http.MethodPatch || g.Method == http.MethodDelete || g.Method == http.MethodPost {
			if _, ok := firstPairedMutation(g.MutationPairs); !ok {
				reason := "unsupported-mutation-method"
				if g.Method != http.MethodPost || len(g.MutationPairs) > 0 {
					reason = firstUnpairedReason(g.MutationPairs)
				}
				findings[i] = skippedFinding(g, sourceActor, oracle.StatusSkippedUnpaired, reason)
				continue
			}
			if g.Method == http.MethodDelete {
				deleteIdx = append(deleteIdx, i)
			} else {
				writeIdx = append(writeIdx, i)
			}
			continue
		}
		findings[i] = skippedFinding(g, sourceActor, oracle.StatusSkippedUnpaired, "unsupported-mutation-method")
	}

	verifyPaths := collectVerifyPaths(opts.Config, inferredVerify)
	threshold := opts.BreakerThreshold
	if threshold <= 0 {
		planned := len(runnableIdx) + len(writeIdx) + len(deleteIdx)
		if planned < 1 {
			planned = 1
		}
		threshold = min(defaultBreakerThreshold, planned)
	}
	runner := &probeRunner{
		ctx:          budgetCtx,
		client:       client,
		cfg:          opts.Config,
		sm:           sm,
		creds:        creds,
		baseOverride: opts.BaseURLOverride,
	}
	breaker := auth.NewCircuitBreaker(threshold, func(vCtx context.Context, actorID string) error {
		vp := verifyPaths[actorID]
		if vp == "" {
			return nil
		}
		vpPath, vpQuery := vp, ""
		if qIdx := strings.IndexByte(vp, '?'); qIdx >= 0 {
			vpPath, vpQuery = vp[:qIdx], vp[qIdx+1:]
		}
		snap := runner.probe(vCtx, actorID, align.ProbeVector{
			Method:      http.MethodGet,
			EscapedPath: vpPath,
			RawQuery:    vpQuery,
		})
		if snap.TransportError != "" || snap.StatusCode < 200 || snap.StatusCode > 299 ||
			oracle.IsLoginRedirect(snap.StatusCode, snap.Location) || oracle.IsHTMLLoginWall(snap.ContentType, snap.RawBody) {
			return &auth.AuthError{Code: auth.ErrCodeAuthBroken, Actor: actorID, Message: "verify_url failed mid-run"}
		}
		return nil
	})
	runner.breaker = breaker

	workers := opts.Workers
	if workers <= 0 {
		workers = defaultWorkers
	}
	if workers > len(runnableIdx) && len(runnableIdx) > 0 {
		workers = len(runnableIdx)
	}

	var canaryMu sync.Mutex
	matchedCanaries := make(map[string]struct{})
	recordCanaries := func(names []string) {
		if len(names) == 0 {
			return
		}
		canaryMu.Lock()
		for _, n := range names {
			matchedCanaries[n] = struct{}{}
		}
		canaryMu.Unlock()
	}

	shortCircuit := opts.Profile == "" || opts.Profile == "pr-gate"
	jobs := make(chan int, len(runnableIdx))
	for _, idx := range runnableIdx {
		jobs <- idx
	}
	close(jobs)

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				g := aligned.Groups[idx]
				findings[idx] = runGroup(budgetCtx, runner, opts, g, sourceActor, traceBVals, shortCircuit, recordCanaries)
			}
		}()
	}
	wg.Wait()

	if opts.AllowMutations {
		runMutationPhase(budgetCtx, runner, opts, aligned, identityIDs, writeIdx, sourceActor, shortCircuit, recordCanaries, findings)
		sort.SliceStable(deleteIdx, func(i, j int) bool {
			di, dj := pathDepth(aligned.Groups[deleteIdx[i]].RouteTemplate), pathDepth(aligned.Groups[deleteIdx[j]].RouteTemplate)
			if di != dj {
				return di > dj
			}
			return aligned.Groups[deleteIdx[i]].RouteTemplate < aligned.Groups[deleteIdx[j]].RouteTemplate
		})
		runMutationPhase(budgetCtx, runner, opts, aligned, identityIDs, deleteIdx, sourceActor, shortCircuit, recordCanaries, findings)
	}

	var preErrors []oracle.IntegrityError
	if bErr := breaker.Err(); bErr != nil {
		preErrors = append(preErrors, integrityFromErr(auth.ErrCodeAuthBroken, bErr))
	}

	return oracle.FinalizeRun(oracle.FinalizeInput{
		Config:          opts.Config,
		HasTraceB:       hasTraceB,
		Findings:        findings,
		MatchedCanaries: matchedCanaries,
		PrecheckErrors:  preErrors,
		DurationMs:      time.Since(start).Milliseconds(),
	})
}

func runGroup(
	ctx context.Context,
	runner *probeRunner,
	opts Options,
	g align.AlignedGroup,
	sourceActor string,
	traceBVals map[string]struct{},
	shortCircuit bool,
	recordCanaries func([]string),
) oracle.Finding {
	breaker := runner.breaker
	if ctx.Err() != nil {
		return skippedFinding(g, sourceActor, oracle.StatusSkippedBudget, "budget-exhausted")
	}
	if bErr := breaker.Err(); bErr != nil {
		return skippedFinding(g, sourceActor, oracle.StatusInconclusive, "auth-broken")
	}
	if len(g.Representatives) == 0 {
		return skippedFinding(g, sourceActor, oracle.StatusInconclusive, "no-representative")
	}
	rep := g.Representatives[0]

	// Call 1: Owner Liveness P_A1.
	a1Host, a1CtxHdrs := extractActorHeaders(opts.Config, sourceActor)
	if a1Host == "" {
		a1Host = rep.URL.Host
	}
	a1Vec := align.ProbeVector{
		Method:      rep.Method,
		Host:        a1Host,
		EscapedPath: rep.URL.EscapedPath,
		RawQuery:    rep.URL.RawQuery,
		Headers:     a1CtxHdrs,
	}
	a1Snap := runner.probe(ctx, sourceActor, a1Vec)
	_ = breaker.RecordOutcome(ctx, sourceActor, a1Snap.StatusCode, a1Snap.Location, a1Snap.ContentType, a1Snap.RawBody)

	if ctx.Err() != nil && a1Snap.TransportError != "" {
		return skippedFinding(g, sourceActor, oracle.StatusSkippedBudget, "budget-exhausted")
	}

	if len(a1Snap.Leaves) > 0 && opts.Config != nil {
		hitNames, _ := oracle.MatchCanaries(a1Snap.Leaves, opts.Config.Canaries[sourceActor], sourceActor, true, nil)
		recordCanaries(hitNames)
	}

	if a1Snap.TransportError != "" || a1Snap.StatusCode < 200 || a1Snap.StatusCode > 299 ||
		oracle.IsHTMLLoginWall(a1Snap.ContentType, a1Snap.RawBody) || len(a1Snap.Leaves) == 0 {
		return oracle.EvaluateProbe(oracle.ProbeEvalInput{
			Group:       g,
			SourceActor: sourceActor,
			Vector:      a1Vec,
			A1:          a1Snap,
			Config:      opts.Config,
			Baseline:    opts.Baseline,
		})
	}

	// Build Calls 2..N: aligned Hybrid-Swap / foreign vectors + explicit Call 3 P_Anon.
	probes := append([]align.ProbeVector(nil), g.Vectors...)
	probes = append(probes, align.ProbeVector{
		Kind:        align.VectorPureForeign,
		ContextMode: align.ContextNative,
		ProbeActor:  "anonymous",
		Method:      rep.Method,
		Host:        a1Host,
		EscapedPath: rep.URL.EscapedPath,
		RawQuery:    rep.URL.RawQuery,
	})

	state := &groupState{
		bOwn: make(map[string]*oracle.ProbeSnapshot),
		neg:  make(map[string]*oracle.ProbeSnapshot),
	}

	var best *oracle.Finding
	for _, vec := range probes {
		if ctx.Err() != nil {
			f := skippedFinding(g, sourceActor, oracle.StatusSkippedBudget, "budget-exhausted")
			return pickBestOr(best, f)
		}
		if vec.ProbeActor != "anonymous" && breaker.Err() != nil {
			f := skippedFinding(g, sourceActor, oracle.StatusInconclusive, "auth-broken")
			f.ProbeActor = vec.ProbeActor
			best = chooseHigherFinding(best, f)
			continue
		}

		pSnap := runner.probe(ctx, vec.ProbeActor, vec)
		if vec.ProbeActor != "anonymous" {
			_ = breaker.RecordOutcome(ctx, vec.ProbeActor, pSnap.StatusCode, pSnap.Location, pSnap.ContentType, pSnap.RawBody)
		}
		if ctx.Err() != nil && pSnap.TransportError != "" {
			f := skippedFinding(g, sourceActor, oracle.StatusSkippedBudget, "budget-exhausted")
			return pickBestOr(best, f)
		}

		evalIn := oracle.ProbeEvalInput{
			Group:        g,
			SourceActor:  sourceActor,
			ProbeActor:   vec.ProbeActor,
			Vector:       vec,
			A1:           a1Snap,
			Probe:        pSnap,
			Config:       opts.Config,
			Baseline:     opts.Baseline,
			TraceBValues: traceBVals,
		}
		finding := oracle.EvaluateProbe(evalIn)

		if finding.NeedsEscalation {
			evalIn.A2, evalIn.BOwn, evalIn.Neg = fetchLazyEscalation(ctx, runner, opts, g, sourceActor, vec, a1Vec, state)
			finding = oracle.EvaluateProbe(evalIn)
		}

		best = chooseHigherFinding(best, finding)
		if shortCircuit && finding.Status == oracle.StatusConfirmed {
			return finding
		}
	}

	if best != nil {
		return *best
	}
	return skippedFinding(g, sourceActor, oracle.StatusPass, "no-probes-needed")
}

func fetchLazyEscalation(
	ctx context.Context,
	runner *probeRunner,
	opts Options,
	g align.AlignedGroup,
	sourceActor string,
	vec align.ProbeVector,
	a1Vec align.ProbeVector,
	state *groupState,
) (*oracle.ProbeSnapshot, *oracle.ProbeSnapshot, *oracle.ProbeSnapshot) {
	breaker := runner.breaker
	state.mu.Lock()
	hasA2, a2 := state.hasA2, state.a2
	bOwnActor := vec.ProbeActor
	if bOwnActor == "anonymous" && g.MatchedB != nil {
		bOwnActor = g.MatchedB.Actor
	}
	bOwn, hasBOwn := state.bOwn[bOwnActor]
	neg, hasNeg := state.neg[vec.ProbeActor]
	state.mu.Unlock()

	if !hasA2 && ctx.Err() == nil && breaker.Err() == nil {
		snap := runner.probe(ctx, sourceActor, a1Vec)
		_ = breaker.RecordOutcome(ctx, sourceActor, snap.StatusCode, snap.Location, snap.ContentType, snap.RawBody)
		a2 = &snap
		state.mu.Lock()
		state.a2, state.hasA2 = a2, true
		state.mu.Unlock()
	}

	if !hasBOwn && g.MatchedB != nil && bOwnActor != "" && bOwnActor != "anonymous" && ctx.Err() == nil && breaker.Err() == nil {
		bHost, bHdrs := extractActorHeaders(opts.Config, bOwnActor)
		if bHost == "" {
			bHost = g.MatchedB.URL.Host
		}
		snap := runner.probe(ctx, bOwnActor, align.ProbeVector{
			Method:      g.MatchedB.Method,
			Host:        bHost,
			EscapedPath: g.MatchedB.URL.EscapedPath,
			RawQuery:    g.MatchedB.URL.RawQuery,
			Headers:     bHdrs,
		})
		_ = breaker.RecordOutcome(ctx, bOwnActor, snap.StatusCode, snap.Location, snap.ContentType, snap.RawBody)
		bOwn = &snap
		state.mu.Lock()
		state.bOwn[bOwnActor] = bOwn
		state.mu.Unlock()
	}

	if !hasNeg && ctx.Err() == nil {
		if negPath, ok := buildNegativePath(vec.EscapedPath); ok {
			negActor := vec.ProbeActor
			if negActor == "anonymous" {
				negActor = sourceActor
			}
			negVec := vec
			negVec.EscapedPath = negPath
			snap := runner.probe(ctx, negActor, negVec)
			neg = &snap
			state.mu.Lock()
			state.neg[vec.ProbeActor] = neg
			state.mu.Unlock()
		} else {
			state.mu.Lock()
			state.neg[vec.ProbeActor] = nil
			state.mu.Unlock()
		}
	}
	return a2, bOwn, neg
}

func skippedFinding(g align.AlignedGroup, sourceActor string, st oracle.Status, reason string) oracle.Finding {
	var testName string
	var cleanPath string
	if len(g.Representatives) > 0 {
		testName = g.Representatives[0].TestName
		cleanPath, _ = trace.RedactRawURL(g.Representatives[0].URL.EscapedPath)
	} else {
		cleanPath = g.RouteTemplate
	}
	return oracle.Finding{
		Status:        st,
		Method:        g.Method,
		RouteTemplate: g.RouteTemplate,
		Lane:          g.Lane,
		SourceActor:   sourceActor,
		TestName:      testName,
		Evidence: oracle.SanitizedEvidence{
			Reason:          reason,
			SanitizedMethod: g.Method,
			SanitizedPath:   cleanPath,
		},
	}
}

func chooseHigherFinding(cur *oracle.Finding, cand oracle.Finding) *oracle.Finding {
	if cur == nil {
		c := cand
		return &c
	}
	if statusPriority(cand.Status) > statusPriority(cur.Status) {
		c := cand
		return &c
	}
	return cur
}

func pickBestOr(best *oracle.Finding, fallback oracle.Finding) oracle.Finding {
	if best != nil && statusPriority(best.Status) > statusPriority(fallback.Status) {
		return *best
	}
	return fallback
}

func statusPriority(s oracle.Status) int {
	switch s {
	case oracle.StatusConfirmed:
		return 6
	case oracle.StatusSuspected:
		return 5
	case oracle.StatusBaselined:
		return 4
	case oracle.StatusInconclusive:
		return 3
	case oracle.StatusSkippedBudget:
		return 2
	case oracle.StatusPass:
		return 1
	default:
		return 0
	}
}

func integrityFromErr(fallbackCode string, err error) oracle.IntegrityError {
	var ae *auth.AuthError
	if errors.As(err, &ae) {
		return oracle.IntegrityError{Code: ae.Code, Message: ae.Error()}
	}
	return oracle.IntegrityError{Code: fallbackCode, Message: err.Error()}
}
