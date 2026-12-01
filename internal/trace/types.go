// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package trace

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/TheZen46/tenantdiff/internal/config"
)

// Hard limits and schema constants from docs/design/02-contracts-and-schemas.md §2.
const (
	SupportedSchemaV    = 1
	MaxBodyBytes        = 256 * 1024
	MaxLineBytes        = 600 * 1024
	MaxURLLength        = 8192
	MaxHeadersCount     = 64
	MaxHeaderValueBytes = 4096
	MaxRouteHintLength  = 512
	MaxTestNameLength   = 256
)

// Skip reasons emitted deterministically by the trace parser.
const (
	SkipReasonBodyTruncated     = "body-truncated"
	SkipReasonUnsupportedMethod = "unsupported-method"
	SkipReasonAuthOrStaticNoise = "auth-or-static-noise"
	SkipReasonNon2xx            = "non-2xx"
	SkipReasonNonJSONPayload    = "non-json-payload"
)

// QueryParam preserves raw query key/value pairs without net/url.Values mangling.
type QueryParam struct {
	Key       string
	Value     string
	Raw       string
	HasEquals bool
}

// ParsedURL stores canonical path and query representations without corrupting encoding.
type ParsedURL struct {
	Raw                      string
	Scheme                   string
	Host                     string
	EscapedPath              string
	NormalizedPathNoTrailing string
	RawQuery                 string
	CanonicalQueryKey        string
	QueryParams              []QueryParam
}

// LeafType classifies normalized JSON leaf values.
type LeafType string

const (
	LeafString LeafType = "string"
	LeafNumber LeafType = "number"
	LeafBool   LeafType = "bool"
	LeafNull   LeafType = "null"
)

// JSONLeaf represents one deterministic flattened JSON value at a canonical path.
type JSONLeaf struct {
	Path  string
	Type  LeafType
	Value string
}

// Record represents one eligible, sanitized 2xx HTTP JSON exchange from trace.jsonl.
type Record struct {
	Line       int
	Actor      string
	Method     string
	URL        ParsedURL
	Status     int
	ReqHeaders map[string]string
	ResHeaders map[string]string
	ReqBody    json.RawMessage
	ResBody    json.RawMessage
	ResLeaves  []JSONLeaf
	RouteHint  string
	TestName   string
	Seq        int
	SchemaV    int
}

// SkippedRecord documents why a trace line did not enter the eligible probe pool.
type SkippedRecord struct {
	Line   int
	Actor  string
	Method string
	URL    string
	Status int
	Reason string
}

// TripwireHit records a Secret-Tripwire finding without storing raw secret bytes.
type TripwireHit struct {
	Line     int
	Location string
	Category string
	Key      string
}

// SecretTripwireError is returned in strict CI mode when raw credentials appear in trace.jsonl.
type SecretTripwireError struct {
	Hits []TripwireHit
}

func (e *SecretTripwireError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "[SECRET_IN_TRACE] detected %d secret/credential violation(s) in trace:", len(e.Hits))
	limit := len(e.Hits)
	if limit > 10 {
		limit = 10
	}
	for i := 0; i < limit; i++ {
		h := e.Hits[i]
		fmt.Fprintf(&b, " line=%d location=%s category=%s key=%s;", h.Line, h.Location, h.Category, h.Key)
	}
	if len(e.Hits) > limit {
		fmt.Fprintf(&b, " (+%d more)", len(e.Hits)-limit)
	}
	return b.String()
}

// WireRecord is the canonical JSONL wire schema (schema_v=1) emitted by recorders and consumed by ParseFile.
type WireRecord struct {
	Actor      string            `json:"actor"`
	Method     string            `json:"method"`
	URL        string            `json:"url"`
	Status     int               `json:"status"`
	ResBody    json.RawMessage   `json:"res_body,omitempty"`
	ReqBody    json.RawMessage   `json:"req_body,omitempty"`
	Host       string            `json:"host,omitempty"`
	ReqHeaders map[string]string `json:"req_headers,omitempty"`
	ResHeaders map[string]string `json:"res_headers,omitempty"`
	RouteHint  string            `json:"route_hint,omitempty"`
	TestName   string            `json:"test_name,omitempty"`
	Seq        *int              `json:"seq,omitempty"`
	Truncated  bool              `json:"truncated,omitempty"`
	SchemaV    *int              `json:"schema_v,omitempty"`
}

// ParseOptions configures trace.jsonl parsing and Secret-Tripwire enforcement.
type ParseOptions struct {
	Config          *config.Config
	StrictSecrets   bool
	BaseURLOverride string
}

// ParseResult aggregates eligible records, explicit skips, Secret-Tripwire hits, and warnings.
type ParseResult struct {
	Records      []Record
	Skipped      []SkippedRecord
	TripwireHits []TripwireHit
	Warnings     []string
	TotalLines   int
}
