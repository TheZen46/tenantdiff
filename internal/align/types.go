// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package align

import (
	"github.com/TheZen46/tenantdiff/internal/config"
	"github.com/TheZen46/tenantdiff/internal/trace"
)

// Lane identifies the differential oracle classification lane for an aligned route group.
type Lane string

// MatchSource records which deterministic cascade stage produced the canonical route template.
type MatchSource string

// VectorKind classifies deterministic O(1)/O(L) probe variants for differential replay.
type VectorKind string

// ContextMode identifies whether a probe carries the probe actor's native context or spoofs source context.
type ContextMode string

const (
	LaneTwinMatched   Lane = "twin_matched"
	LaneSharedLiteral Lane = "shared_literal"
	LaneAOnlyBFLA     Lane = "a_only_bfla"

	MatchExactLiteral  MatchSource = "exact_literal"
	MatchRouteHint     MatchSource = "route_hint"
	MatchTenantContext MatchSource = "tenant_context"
	MatchRegexID       MatchSource = "regex_id"
	MatchStaticPath    MatchSource = "static_path"

	VectorPureForeign         VectorKind = "pure_foreign"
	VectorParentBLeafA        VectorKind = "parent_b_leaf_a"
	VectorTransportSplitBrain VectorKind = "transport_split_brain"

	ContextNative        ContextMode = "native_context"
	ContextSpoofedSource ContextMode = "spoofed_source_context"
)

// ProbeVector describes one concrete cross-actor HTTP probe target derived without 2^k combinations.
type ProbeVector struct {
	Kind                        VectorKind
	ContextMode                 ContextMode
	ProbeActor, Method          string
	Host, EscapedPath, RawQuery string
	Headers                     map[string]string
	Swapped                     []string
}

// MutationPair links a source mutation record to its verified GET read-back record when safe to replay.
type MutationPair struct {
	Mutation       trace.Record
	ReadBack       *trace.Record
	Paired         bool
	IsSubAction    bool
	UnpairedReason string
}

// AlignedGroup holds canonicalized trace_a representatives, optional trace_b twin, and probe vectors.
type AlignedGroup struct {
	Method, RouteTemplate, QuerySemKey string
	QuerySemKeys                       []string
	Lane                               Lane
	MatchSource                        MatchSource
	IsSharedPolicy, IsAdminOnly        bool
	Representatives                    []trace.Record
	TotalSourceCount                   int
	MatchedB                           *trace.Record
	Vectors                            []ProbeVector
	MutationPairs                      []MutationPair
}

// Options configures deterministic alignment, K deduplication, and target probe actors.
type Options struct {
	Config         *config.Config
	SourceActor    string
	ProbeActors    []string
	MaxPerTemplate int
}

// Result summarizes aligned route groups and GET-paired mutations for differential probing.
type Result struct {
	Groups        []AlignedGroup
	MutationPairs []MutationPair
	HasTraceB     bool
}
