// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package align

import (
	"maps"
	"net/url"
	"sort"
	"strings"

	"github.com/TheZen46/tenantdiff/internal/config"
	"github.com/TheZen46/tenantdiff/internal/trace"
)

// GenerateVectors builds up to 4 deterministic O(1)/O(L) probe vectors for (source, probeActor):
// Pure Foreign, optional Parent-B / Leaf-A, and optional Transport Split-Brain variants.
func GenerateVectors(source trace.Record, matchedB *trace.Record, sourceActor, probeActor string, cfg *config.Config) []ProbeVector {
	srcHost, srcHeaders := actorTransportContext(cfg, sourceActor, &source)
	dstHost, dstHeaders := actorTransportContext(cfg, probeActor, matchedB)
	if dstHost == "" {
		dstHost = srcHost
	}
	var out []ProbeVector
	seen := make(map[string]struct{}, 4)
	add := func(v ProbeVector) {
		if len(out) >= 4 {
			return
		}
		sig := vectorSignature(v)
		if _, dup := seen[sig]; !dup {
			seen[sig], out = struct{}{}, append(out, v)
		}
	}
	add(ProbeVector{VectorPureForeign, ContextNative, probeActor, source.Method, dstHost, source.URL.EscapedPath, source.URL.RawQuery, maps.Clone(dstHeaders), nil})
	if hp, hq, swapped, ok := buildParentBLeafA(source, matchedB, sourceActor, probeActor, cfg); ok {
		add(ProbeVector{VectorParentBLeafA, ContextNative, probeActor, source.Method, dstHost, hp, hq, maps.Clone(dstHeaders), swapped})
	}
	if len(srcHeaders) > 0 || srcHost != dstHost {
		var labels []string
		if srcHost != dstHost {
			labels = append(labels, "header:Host")
		}
		if cfg != nil {
			for _, hk := range cfg.TenantContext.Headers {
				if !strings.EqualFold(hk, "Host") {
					labels = append(labels, "header:"+hk)
				}
			}
		}
		add(ProbeVector{VectorTransportSplitBrain, ContextSpoofedSource, probeActor, source.Method, srcHost, source.URL.EscapedPath, source.URL.RawQuery, maps.Clone(srcHeaders), labels})
	}
	if qs, qn, ok := swapTenantQuery(source.URL.QueryParams, sourceActor, probeActor, cfg); ok {
		add(ProbeVector{VectorTransportSplitBrain, ContextNative, probeActor, source.Method, dstHost, source.URL.EscapedPath, qs, maps.Clone(dstHeaders), qn})
	}
	return out
}

func buildParentBLeafA(source trace.Record, matchedB *trace.Record, sourceActor, probeActor string, cfg *config.Config) (string, string, []string, bool) {
	segsA, leafIdx := strings.Split(source.URL.EscapedPath, "/"), -1
	for i := len(segsA) - 1; i >= 1 && leafIdx < 0; i-- {
		if seg := segsA[i]; seg != "" && (isIDSegment(seg) || hasActorSlotVal(seg, sourceActor, cfg)) {
			leafIdx = i
		}
	}
	if leafIdx <= 1 {
		return "", "", nil, false
	}
	var segsB []string
	if matchedB != nil {
		segsB = strings.Split(matchedB.URL.EscapedPath, "/")
	}
	newSegs, swapped, slotOrder := append([]string(nil), segsA...), []string(nil), sortedSlotNames(cfg)
	for i := 1; i < leafIdx; i++ {
		if seg := segsA[i]; seg == "" {
			continue
		} else if slot, dstVal, ok := lookupSlotSwap("", seg, sourceActor, probeActor, slotOrder, cfg); ok {
			newSegs[i], swapped = url.PathEscape(dstVal), append(swapped, "path:"+slot)
		} else if len(segsB) == len(segsA) && segsB[i] != "" && segsB[i] != seg && isIDSegment(seg) && isIDSegment(segsB[i]) {
			newSegs[i], swapped = segsB[i], append(swapped, "path_parent")
		}
	}
	newQuery := source.URL.RawQuery
	if qs, qn, ok := swapTenantQuery(source.URL.QueryParams, sourceActor, probeActor, cfg); ok {
		newQuery, swapped = qs, append(swapped, qn...)
	}
	return strings.Join(newSegs, "/"), newQuery, swapped, len(swapped) > 0
}

func hasActorSlotVal(seg, actorID string, cfg *config.Config) bool {
	if cfg != nil {
		for _, slotMap := range cfg.TenantContext.Values {
			if v := slotMap[actorID]; v != "" && (v == seg || url.PathEscape(v) == seg) {
				return true
			}
		}
	}
	return false
}

func lookupSlotSwap(pref, val, srcActor, dstActor string, slotOrder []string, cfg *config.Config) (string, string, bool) {
	if cfg == nil {
		return "", "", false
	}
	decoded, err := url.PathUnescape(val)
	if err != nil {
		decoded = val
	}
	if pref != "" {
		if vals := cfg.TenantContext.Values[pref]; vals[dstActor] != "" && vals[dstActor] != val {
			return pref, vals[dstActor], true
		}
	}
	for _, slot := range slotOrder {
		if vals := cfg.TenantContext.Values[slot]; vals[srcActor] != "" && vals[dstActor] != "" && vals[srcActor] != vals[dstActor] && (vals[srcActor] == val || vals[srcActor] == decoded) {
			return slot, vals[dstActor], true
		}
	}
	return "", "", false
}

func swapTenantQuery(params []trace.QueryParam, srcActor, dstActor string, cfg *config.Config) (string, []string, bool) {
	if cfg == nil || len(params) == 0 || len(cfg.TenantContext.QueryKeys) == 0 {
		return "", nil, false
	}
	allowed := make(map[string]struct{}, len(cfg.TenantContext.QueryKeys))
	for _, k := range cfg.TenantContext.QueryKeys {
		allowed[strings.ToLower(strings.TrimSpace(k))] = struct{}{}
	}
	slotOrder, out, swapped := sortedSlotNames(cfg), append([]trace.QueryParam(nil), params...), []string(nil)
	for i, qp := range out {
		lk := strings.ToLower(strings.TrimSpace(qp.Key))
		if _, ok := allowed[lk]; !ok {
			continue
		}
		if _, dstVal, ok := lookupSlotSwap(lk, qp.Value, srcActor, dstActor, slotOrder, cfg); ok {
			out[i].Value = dstVal
			if qp.HasEquals {
				eq := strings.IndexByte(qp.Raw, '=')
				out[i].Raw = qp.Raw[:eq+1] + url.QueryEscape(dstVal)
			}
			swapped = append(swapped, "query:"+qp.Key)
		}
	}
	return trace.RebuildRawQuery(out), swapped, len(swapped) > 0
}

func actorTransportContext(cfg *config.Config, actorID string, sample *trace.Record) (string, map[string]string) {
	headers, host := make(map[string]string), ""
	if cfg != nil {
		if actor, ok := cfg.Actors[actorID]; ok {
			for k, v := range actor.Context {
				if strings.EqualFold(k, "Host") {
					host = v
				} else {
					headers[k] = v
				}
			}
			if host == "" && actor.BaseURL != "" {
				if u, err := url.Parse(actor.BaseURL); err == nil {
					host = u.Host
				}
			}
		}
		for _, hk := range cfg.TenantContext.Headers {
			if strings.EqualFold(hk, "Host") && host == "" {
				host = cfg.TenantContext.Values[strings.ToLower(hk)][actorID]
			} else if !strings.EqualFold(hk, "Host") && headers[hk] == "" {
				if v := cfg.TenantContext.Values[hk][actorID]; v != "" {
					headers[hk] = v
				} else if v := cfg.TenantContext.Values[strings.ToLower(hk)][actorID]; v != "" {
					headers[hk] = v
				}
			}
		}
	}
	if host == "" && sample != nil {
		host = sample.URL.Host
	}
	if len(headers) == 0 {
		headers = nil
	}
	return host, headers
}

func sortedSlotNames(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	names := make([]string, 0, len(cfg.TenantContext.Values))
	for s := range cfg.TenantContext.Values {
		names = append(names, s)
	}
	sort.Strings(names)
	return names
}

func vectorSignature(v ProbeVector) string {
	keys := make([]string, 0, len(v.Headers))
	for k := range v.Headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	sig := string(v.ContextMode) + "|" + v.Host + "|" + v.EscapedPath + "|" + v.RawQuery
	for _, k := range keys {
		sig += "|" + k + "=" + v.Headers[k]
	}
	return sig
}
