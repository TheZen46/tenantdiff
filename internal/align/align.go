// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package align

import (
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/TheZen46/tenantdiff/internal/config"
	"github.com/TheZen46/tenantdiff/internal/trace"
)

var (
	reUUID    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reULID    = regexp.MustCompile(`(?i)^[0-7][0-9A-HJKMNP-TV-Z]{25}$`)
	rePureInt = regexp.MustCompile(`^[0-9]+$`)
	reHexTok  = regexp.MustCompile(`^[0-9a-fA-F]{8,}$`)
	pagKeys   = map[string]struct{}{"page": {}, "per_page": {}, "limit": {}, "offset": {}, "cursor": {}, "after": {}, "before": {}, "sort": {}, "order": {}, "_": {}, "ts": {}}
	laneRank  = map[Lane]int{LaneTwinMatched: 0, LaneSharedLiteral: 1, LaneAOnlyBFLA: 2}
)

type groupKey struct{ method, template, querySemKey string }
type groupBucket struct {
	key         groupKey
	matchSource MatchSource
	queryKeys   []string
	sources     []trace.Record
	twins       []trace.Record
}

// Align groups eligible source records deterministically against optional Trace_B records,
// generates O(1)/O(L) Hybrid-Swap vectors, and pairs GET read-backs for mutations.
func Align(traceA, traceB []trace.Record, opts Options) Result {
	srcActor := opts.SourceActor
	if srcActor == "" && len(traceA) > 0 {
		srcActor = traceA[0].Actor
	}
	probeActors := append([]string(nil), opts.ProbeActors...)
	if len(probeActors) == 0 && opts.Config != nil {
		for id := range opts.Config.Actors {
			if id != srcActor {
				probeActors = append(probeActors, id)
			}
		}
		sort.Strings(probeActors)
	}
	litCommon, slotOrder := intersectLiterals(traceA, traceB), orderedSlots(opts.Config)
	mutPairs := PairMutations(traceA)
	pairedPaths, pairByLine := make(map[string]struct{}, len(mutPairs)), make(map[int]MutationPair, len(mutPairs))
	for _, mp := range mutPairs {
		if mp.Paired {
			pairedPaths[resourcePairKey(mp.Mutation)] = struct{}{}
		}
		pairByLine[mp.Mutation.Line] = mp
	}
	buckets := make(map[groupKey]*groupBucket)
	for i, list := range [][]trace.Record{traceA, traceB} {
		for _, rec := range list {
			tmpl, msrc := normalizeRouteTemplate(rec, litCommon, slotOrder, opts.Config)
			qkeys := extractQuerySemKeys(rec.URL.QueryParams)
			gk := groupKey{rec.Method, tmpl, strings.Join(qkeys, "&")}
			b, ok := buckets[gk]
			if !ok {
				if i != 0 {
					continue
				}
				b = &groupBucket{key: gk, matchSource: msrc, queryKeys: qkeys}
				buckets[gk] = b
			}
			if i == 0 {
				b.sources = append(b.sources, rec)
			} else {
				b.twins = append(b.twins, rec)
			}
		}
	}
	sharedSet, adminSet := policyRouteSet(opts.Config, false), policyRouteSet(opts.Config, true)
	var srcCanaries []string
	if opts.Config != nil && srcActor != "" {
		for _, c := range opts.Config.Canaries[srcActor] {
			if c.Value != "" {
				srcCanaries = append(srcCanaries, c.Value)
			}
		}
	}
	maxK, groups := max(opts.MaxPerTemplate, 1), make([]AlignedGroup, 0, len(buckets))
	for _, b := range buckets {
		reps := selectRepresentatives(b.sources, maxK, srcCanaries, pairedPaths)
		matchedB := selectMatchedB(b.twins, reps[0])
		lane := LaneAOnlyBFLA
		if len(traceB) > 0 && (len(b.twins) > 0 || matchedB != nil) {
			if lane = LaneTwinMatched; b.matchSource == MatchExactLiteral {
				lane = LaneSharedLiteral
			}
		}
		pk := b.key.method + " " + trimTrailingSlash(b.key.template)
		_, isShared := sharedSet[pk]
		_, isAdmin := adminSet[pk]
		var vectors []ProbeVector
		for _, pa := range probeActors {
			vectors = append(vectors, GenerateVectors(reps[0], matchedB, srcActor, pa, opts.Config)...)
		}
		var groupMuts []MutationPair
		for _, rep := range reps {
			if mp, ok := pairByLine[rep.Line]; ok {
				groupMuts = append(groupMuts, mp)
			}
		}
		groups = append(groups, AlignedGroup{
			Method: b.key.method, RouteTemplate: b.key.template, QuerySemKeys: b.queryKeys, QuerySemKey: b.key.querySemKey,
			Lane: lane, MatchSource: b.matchSource, IsSharedPolicy: isShared, IsAdminOnly: isAdmin,
			Representatives: reps, TotalSourceCount: len(b.sources), MatchedB: matchedB, Vectors: vectors, MutationPairs: groupMuts,
		})
	}
	sort.Slice(groups, func(i, j int) bool {
		a, b := groups[i], groups[j]
		if laneRank[a.Lane] != laneRank[b.Lane] {
			return laneRank[a.Lane] < laneRank[b.Lane]
		}
		if a.Method != b.Method {
			return a.Method < b.Method
		}
		if a.RouteTemplate != b.RouteTemplate {
			return a.RouteTemplate < b.RouteTemplate
		}
		return a.QuerySemKey < b.QuerySemKey
	})
	return Result{Groups: groups, MutationPairs: mutPairs, HasTraceB: len(traceB) > 0}
}

// PairMutations pairs PUT/PATCH/DELETE mutations (and single-resource POST/PUT/PATCH sub-actions)
// with eligible GET read-backs on the same resource or parent resource, enforcing the anti-filter-API query guard.
func PairMutations(traceA []trace.Record) []MutationPair {
	getsByRes := make(map[string][]trace.Record)
	for _, rec := range traceA {
		if rec.Method == "GET" && rec.Status >= 200 && rec.Status <= 299 && len(rec.ResLeaves) > 0 {
			getsByRes[resourcePairKey(rec)] = append(getsByRes[resourcePairKey(rec)], rec)
		}
	}
	var pairs []MutationPair
	for _, rec := range traceA {
		isPOST := rec.Method == "POST"
		if !isPOST && rec.Method != "PUT" && rec.Method != "PATCH" && rec.Method != "DELETE" {
			continue
		}
		var cands []trace.Record
		var isSubAction bool
		if isPOST {
			pKey, ok := parentResourcePairKey(rec)
			if !ok {
				continue
			}
			cands = getsByRes[pKey]
			if len(cands) == 0 {
				continue
			}
			isSubAction = true
		} else {
			if rec.Status == 202 {
				pairs = append(pairs, MutationPair{Mutation: rec, UnpairedReason: "async-202-unsupported"})
				continue
			}
			cands = getsByRes[resourcePairKey(rec)]
			if len(cands) == 0 {
				if pKey, ok := parentResourcePairKey(rec); ok && len(getsByRes[pKey]) > 0 {
					cands = getsByRes[pKey]
					isSubAction = true
				}
			}
		}
		if len(cands) == 0 {
			pairs = append(pairs, MutationPair{Mutation: rec, UnpairedReason: "no-matching-get"})
			continue
		}
		if len(rec.URL.QueryParams) > 0 {
			var matched []trace.Record
			for _, g := range cands {
				if g.URL.CanonicalQueryKey == rec.URL.CanonicalQueryKey {
					matched = append(matched, g)
				}
			}
			if len(matched) == 0 {
				pairs = append(pairs, MutationPair{Mutation: rec, IsSubAction: isSubAction, UnpairedReason: "query-filter-mismatch"})
				continue
			}
			cands = matched
		}
		sorted := append([]trace.Record(nil), cands...)
		sort.Slice(sorted, func(i, j int) bool {
			a, b := sorted[i], sorted[j]
			if sa, sb := readableStringLeafCount(a), readableStringLeafCount(b); sa != sb {
				return sa > sb
			}
			if qa, qb := len(a.URL.QueryParams) == 0, len(b.URL.QueryParams) == 0; qa != qb {
				return qa
			}
			if len(a.ResLeaves) != len(b.ResLeaves) {
				return len(a.ResLeaves) > len(b.ResLeaves)
			}
			if a.Seq != b.Seq {
				return a.Seq > b.Seq
			}
			return cmpStableRecordTie(a, b)
		})
		pairs = append(pairs, MutationPair{Mutation: rec, ReadBack: &sorted[0], Paired: true, IsSubAction: isSubAction})
	}
	return pairs
}

// parentResourcePairKey returns the parent resource lookup key when rec is a static sub-action
// path under an ID-bearing resource (e.g. POST /api/items/42/archive -> /api/items/42).
func parentResourcePairKey(rec trace.Record) (string, bool) {
	trimmed := strings.TrimPrefix(rec.URL.NormalizedPathNoTrailing, "/")
	if trimmed == "" {
		return "", false
	}
	segs := strings.Split(trimmed, "/")
	if len(segs) < 3 {
		return "", false
	}
	lastRaw := segs[len(segs)-1]
	last, err := url.PathUnescape(lastRaw)
	if err != nil {
		last = lastRaw
	}
	if last == "" || (strings.HasPrefix(last, "{") && strings.HasSuffix(last, "}")) || isIDSegment(last) {
		return "", false
	}
	parentRaw := segs[len(segs)-2]
	parentLast, err := url.PathUnescape(parentRaw)
	if err != nil {
		parentLast = parentRaw
	}
	if !isIDSegment(parentLast) {
		return "", false
	}
	parentPath := "/" + strings.Join(segs[:len(segs)-1], "/")
	return strings.ToLower(rec.URL.Host) + "\x00" + parentPath, true
}

func normalizeRouteTemplate(rec trace.Record, litCommon map[string]struct{}, slotOrder []string, cfg *config.Config) (string, MatchSource) {
	if _, ok := litCommon[rec.Method+" "+rec.URL.EscapedPath]; ok {
		return rec.URL.EscapedPath, MatchExactLiteral
	}
	if rec.RouteHint != "" {
		t := trace.NormalizeRouteHint(rec.RouteHint)
		if idx := strings.IndexByte(t, ' '); idx > 0 && trace.IsAllowedMethod(t[:idx]) {
			t = strings.TrimSpace(t[idx+1:])
		}
		if !strings.HasPrefix(t, "/") {
			t = "/" + t
		}
		return t, MatchRouteHint
	}
	segs, changedSlot, changedRegex := strings.Split(rec.URL.EscapedPath, "/"), false, false
	for i := 1; i < len(segs); i++ {
		seg := segs[i]
		if seg == "" || (strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}")) {
			continue
		}
		decoded, err := url.PathUnescape(seg)
		if err != nil {
			decoded = seg
		}
		matched := false
		for _, slot := range slotOrder {
			for _, v := range cfg.TenantContext.Values[slot] {
				if v != "" && (v == seg || v == decoded) {
					segs[i], changedSlot, matched = "{"+slot+"}", true, true
					break
				}
			}
			if matched {
				break
			}
		}
		if !matched && isIDSegment(decoded) {
			segs[i], changedRegex = "{id}", true
		}
	}
	tmpl := strings.Join(segs, "/")
	if !strings.HasPrefix(tmpl, "/") {
		tmpl = "/" + tmpl
	}
	if changedSlot {
		return tmpl, MatchTenantContext
	}
	if changedRegex {
		return tmpl, MatchRegexID
	}
	return tmpl, MatchStaticPath
}

func orderedSlots(cfg *config.Config) []string {
	if cfg == nil || len(cfg.TenantContext.Values) == 0 {
		return nil
	}
	seen, order := make(map[string]struct{}, len(cfg.TenantContext.Values)), make([]string, 0, len(cfg.TenantContext.Values))
	for _, s := range append(append([]string(nil), cfg.TenantContext.PathSlots...), sortedSlotNames(cfg)...) {
		if _, ok := cfg.TenantContext.Values[s]; ok {
			if _, dup := seen[s]; !dup {
				seen[s], order = struct{}{}, append(order, s)
			}
		}
	}
	return order
}

func isIDSegment(seg string) bool { return reUUID.MatchString(seg) || reULID.MatchString(seg) || rePureInt.MatchString(seg) || reHexTok.MatchString(seg) }

func extractQuerySemKeys(params []trace.QueryParam) []string {
	seen := make(map[string]struct{}, len(params))
	for _, qp := range params {
		k := strings.ToLower(strings.TrimSpace(qp.Key))
		if _, denied := pagKeys[k]; k != "" && !denied {
			seen[k] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func selectRepresentatives(sources []trace.Record, maxK int, canaries []string, pairedPaths map[string]struct{}) []trace.Record {
	type item struct {
		rec      trace.Record
		canaries int
		paired   bool
	}
	cands := make([]item, len(sources))
	for i, rec := range sources {
		_, isPaired := pairedPaths[resourcePairKey(rec)]
		cands[i] = item{rec, countCanaryHits(rec, canaries), isPaired}
	}
	sort.Slice(cands, func(i, j int) bool {
		a, b := cands[i], cands[j]
		if a.canaries != b.canaries {
			return a.canaries > b.canaries
		}
		if a.paired != b.paired {
			return a.paired
		}
		if len(a.rec.ResLeaves) != len(b.rec.ResLeaves) {
			return len(a.rec.ResLeaves) > len(b.rec.ResLeaves)
		}
		return cmpStableRecordTie(a.rec, b.rec)
	})
	reps := make([]trace.Record, min(maxK, len(cands)))
	for i := range reps {
		reps[i] = cands[i].rec
	}
	return reps
}

func selectMatchedB(twins []trace.Record, source trace.Record) *trace.Record {
	if len(twins) == 0 {
		return nil
	}
	sorted := append([]trace.Record(nil), twins...)
	sort.Slice(sorted, func(i, j int) bool {
		if di, dj := sorted[i].URL.Raw != source.URL.Raw, sorted[j].URL.Raw != source.URL.Raw; di != dj {
			return di
		}
		if len(sorted[i].ResLeaves) != len(sorted[j].ResLeaves) {
			return len(sorted[i].ResLeaves) > len(sorted[j].ResLeaves)
		}
		return cmpStableRecordTie(sorted[i], sorted[j])
	})
	return &sorted[0]
}

func cmpStableRecordTie(a, b trace.Record) bool {
	if a.URL.Raw != b.URL.Raw {
		return a.URL.Raw < b.URL.Raw
	}
	if a.Seq != b.Seq {
		return a.Seq < b.Seq
	}
	return a.Line < b.Line
}

func intersectLiterals(traceA, traceB []trace.Record) map[string]struct{} {
	if len(traceA) == 0 || len(traceB) == 0 {
		return nil
	}
	inA, common := make(map[string]struct{}, len(traceA)), make(map[string]struct{})
	for _, rec := range traceA {
		inA[rec.Method+" "+rec.URL.EscapedPath] = struct{}{}
	}
	for _, rec := range traceB {
		k := rec.Method + " " + rec.URL.EscapedPath
		if _, ok := inA[k]; ok {
			common[k] = struct{}{}
		}
	}
	return common
}

func policyRouteSet(cfg *config.Config, admin bool) map[string]struct{} {
	out := make(map[string]struct{})
	if cfg == nil {
		return out
	}
	list := cfg.Policy.SharedEndpoints
	if admin {
		list = cfg.Policy.AdminOnly
	}
	for _, entry := range list {
		if p := strings.Fields(strings.TrimSpace(entry)); len(p) == 2 {
			out[strings.ToUpper(p[0])+" "+trimTrailingSlash(trace.NormalizeRouteHint(p[1]))] = struct{}{}
		}
	}
	return out
}

func countCanaryHits(rec trace.Record, canaries []string) int {
	hits := 0
	for _, c := range canaries {
		found := len(rec.ResBody) > 0 && strings.Contains(string(rec.ResBody), c)
		for _, leaf := range rec.ResLeaves {
			if strings.Contains(leaf.Value, c) {
				found = true
				break
			}
		}
		if found {
			hits++
		}
	}
	return hits
}

func readableStringLeafCount(rec trace.Record) int {
	n := 0
	for _, l := range rec.ResLeaves {
		if l.Type == trace.LeafString && l.Value != "" && l.Value != trace.RedactedSentinel {
			n++
		}
	}
	return n
}

func resourcePairKey(rec trace.Record) string { return strings.ToLower(rec.URL.Host) + "\x00" + rec.URL.NormalizedPathNoTrailing }
func trimTrailingSlash(p string) string {
	if len(p) > 1 {
		if t := strings.TrimRight(p, "/"); t != "" {
			return t
		}
		return "/"
	}
	return p
}
