// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package oracle

import (
	"github.com/TheZen46/tenantdiff/internal/align"
	"github.com/TheZen46/tenantdiff/internal/config"
	"github.com/TheZen46/tenantdiff/internal/trace"
)

// Status identifies the closed-balance verdict status for an aligned endpoint or probe.
type Status string

const (
	StatusConfirmed       Status = "CONFIRMED"
	StatusSuspected       Status = "SUSPECTED"
	StatusPass            Status = "PASS"
	StatusBaselined       Status = "BASELINED"
	StatusInconclusive    Status = "INCONCLUSIVE"
	StatusSkippedBudget   Status = "SKIPPED_BUDGET"
	StatusSkippedEmpty    Status = "SKIPPED_EMPTY"
	StatusSkippedUnpaired Status = "SKIPPED_UNPAIRED"
	StatusSkippedPolicy   Status = "SKIPPED_POLICY"
)

// RuleID identifies the finding rule code (TD001-TD006).
type RuleID string

const (
	RuleBOLARead        RuleID = "TD001"
	RuleBOLAPartialLeak RuleID = "TD002"
	RuleBOLAUnauth      RuleID = "TD003"
	RuleBFLAAction      RuleID = "TD004"
	RuleBOLAMutation    RuleID = "TD005"
	RuleBOLAFKInjection RuleID = "TD006"
)

// ConfirmBasis identifies the deterministic proof mechanism behind a CONFIRMED finding.
type ConfirmBasis string

const (
	BasisCanaryC1            ConfirmBasis = "C1_CANARY"
	BasisExclusiveTransferC2 ConfirmBasis = "C2_TWIN_EXCLUSIVE"
	BasisAdminOnlyBFLAC3     ConfirmBasis = "C3_ADMIN_ONLY"
	BasisCausalWriteC4       ConfirmBasis = "C4_CAUSAL_WRITE"
	BasisCausalFKInjectionC4 ConfirmBasis = "C4_CAUSAL_FK_INJECTION"
)

// ProbeSnapshot holds parsed response metadata and flattened JSON leaves for one HTTP call.
// RawBody is used strictly in RAM for cardinality/soft-error/login inspection and is never serialized in RunResult.
type ProbeSnapshot struct {
	StatusCode     int
	Location       string
	ContentType    string
	ETag           string
	RawBody        []byte
	Leaves         []trace.JSONLeaf
	ItemCount      int
	HasCollection  bool
	RequestTokens  []string
	TransportError string
}

// ProbeEvalInput provides all differential evidence needed to evaluate one probe deterministically.
type ProbeEvalInput struct {
	Group        align.AlignedGroup
	SourceActor  string
	ProbeActor   string
	Vector       align.ProbeVector
	A1           ProbeSnapshot
	A2           *ProbeSnapshot
	Probe        ProbeSnapshot
	BOwn         *ProbeSnapshot
	Neg          *ProbeSnapshot
	Config       *config.Config
	Baseline     *config.Baseline
	TraceBValues map[string]struct{}
}

// SanitizedEvidence contains secret-free finding evidence (no raw tokens, cookies, bodies, or literal canaries).
type SanitizedEvidence struct {
	RuleID           RuleID            `json:"rule_id,omitempty"`
	ConfirmBasis     ConfirmBasis      `json:"confirm_basis,omitempty"`
	Reason           string            `json:"reason"`
	LeakedFields     []string          `json:"leaked_fields,omitempty"`
	CanaryNames      []string          `json:"canary_names,omitempty"`
	StrongCount      int               `json:"strong_count,omitempty"`
	WeakCount        int               `json:"weak_count,omitempty"`
	TotalCountLeak   bool              `json:"total_count_leak,omitempty"`
	ProbeStatusCode  int               `json:"probe_status_code,omitempty"`
	A1StatusCode     int               `json:"a1_status_code,omitempty"`
	SanitizedMethod  string            `json:"sanitized_method"`
	SanitizedHost    string            `json:"sanitized_host,omitempty"`
	SanitizedPath    string            `json:"sanitized_path"`
	SanitizedQuery   string            `json:"sanitized_query,omitempty"`
	ProbeContextMode align.ContextMode `json:"probe_context_mode,omitempty"`
	VectorKind       align.VectorKind  `json:"vector_kind,omitempty"`
	SwappedSlots     []string          `json:"swapped_slots,omitempty"`
}

// Finding represents the final verdict for one aligned route group or probe evaluation.
type Finding struct {
	Status          Status            `json:"status"`
	RuleID          RuleID            `json:"rule_id,omitempty"`
	Fingerprint     string            `json:"fingerprint,omitempty"`
	BaselineReason  string            `json:"baseline_reason,omitempty"`
	Method          string            `json:"method"`
	RouteTemplate   string            `json:"route_template"`
	Lane            align.Lane        `json:"lane"`
	SourceActor     string            `json:"source_actor"`
	ProbeActor      string            `json:"probe_actor,omitempty"`
	TestName        string            `json:"test_name,omitempty"`
	Evidence        SanitizedEvidence `json:"evidence"`
	NeedsEscalation bool              `json:"-"`
}

// CoverageBalance reports the 100% closed accounting equation and unverified_ratio.
type CoverageBalance struct {
	TotalUniqueRoutes int     `json:"total_unique_routes"`
	Evaluated         int     `json:"evaluated"`
	Pass              int     `json:"pass"`
	Confirmed         int     `json:"confirmed"`
	Suspected         int     `json:"suspected"`
	Baselined         int     `json:"baselined"`
	Inconclusive      int     `json:"inconclusive"`
	SkippedBudget     int     `json:"skipped_budget"`
	SkippedEmpty      int     `json:"skipped_empty"`
	SkippedUnpaired   int     `json:"skipped_unpaired"`
	SkippedPolicy     int     `json:"skipped_policy"`
	UnverifiedRatio   float64 `json:"unverified_ratio"`
}

// CanaryAuditResult summarizes the post-A1 Canary Audit check across all 3 v0.1 branches.
type CanaryAuditResult struct {
	DeclaredCount  int      `json:"declared_count"`
	MatchedCount   int      `json:"matched_count"`
	MatchedNames   []string `json:"matched_names,omitempty"`
	MissingNames   []string `json:"missing_names,omitempty"`
	Passed         bool     `json:"passed"`
	FailureCode    string   `json:"failure_code,omitempty"`
	FailureMessage string   `json:"failure_message,omitempty"`
}

// IntegrityError records a blocking exit-2 runtime, config, auth, or coverage integrity failure.
type IntegrityError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// FinalizeInput aggregates findings and execution health signals to compute the final RunResult.
type FinalizeInput struct {
	Config           *config.Config
	HasTraceB        bool
	Findings         []Finding
	MatchedCanaries  map[string]struct{}
	PrecheckErrors   []IntegrityError
	DurationMs       int64
}

// RunResult is the sanitized output of a complete Read-Only differential check run.
type RunResult struct {
	ExitCode        int               `json:"exit_code"`
	Verdict         string            `json:"verdict"`
	Degraded        bool              `json:"degraded"`
	IntegrityErrors []IntegrityError  `json:"integrity_errors,omitempty"`
	Findings        []Finding         `json:"findings"`
	Balance         CoverageBalance   `json:"balance"`
	CanaryAudit     CanaryAuditResult `json:"canary_audit"`
	DurationMs      int64             `json:"duration_ms"`
}
