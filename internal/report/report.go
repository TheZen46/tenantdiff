// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/TheZen46/tenantdiff/internal/config"
	"github.com/TheZen46/tenantdiff/internal/oracle"
)

// JSONSchemaVersion identifies the tenantdiff JSON v1.0 report schema.
const JSONSchemaVersion = "1.0"

var validEnvNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Options controls terminal, JSON, and SARIF report rendering.
type Options struct {
	Profile          string
	Mode             string
	ToolVersion      string
	BaseURL          string
	ConfigPath       string
	SARIFMinSeverity string
	Config           *config.Config
	CIMode           *bool
}

// JSONDocument wraps oracle.RunResult in the versioned v1.0 JSON report envelope.
type JSONDocument struct {
	SchemaVersion string            `json:"schema_version"`
	ToolVersion   string            `json:"tool_version"`
	Profile       string            `json:"profile"`
	Mode          string            `json:"mode"`
	RedactionMode string            `json:"redaction_mode"`
	Result        oracle.RunResult  `json:"result"`
	PoCs          map[string]string `json:"pocs,omitempty"`
}

type aggregatedFinding struct {
	finding oracle.Finding
	count   int
}

// DetectCI reports whether known CI environment variables indicate a CI execution context.
func DetectCI() bool {
	for _, k := range []string{"CI", "GITHUB_ACTIONS", "GITLAB_CI", "CIRCLECI", "BUILDKITE", "TF_BUILD"} {
		v := strings.TrimSpace(os.Getenv(k))
		if v != "" && !strings.EqualFold(v, "false") && v != "0" {
			return true
		}
	}
	return false
}

// RuleMeta returns the canonical rule name and CWE identifier for a v0.1 RuleID.
func RuleMeta(id oracle.RuleID) (string, string) {
	switch id {
	case oracle.RuleBOLARead:
		return "BOLA_READ", "CWE-639"
	case oracle.RuleBOLAPartialLeak:
		return "BOLA_PARTIAL_LEAK", "CWE-200"
	case oracle.RuleBOLAUnauth:
		return "BOLA_UNAUTH", "CWE-862"
	case oracle.RuleBFLAAction:
		return "BFLA_ACTION", "CWE-863"
	case oracle.RuleBOLAMutation:
		return "BOLA_MUTATION", "CWE-639"
	case oracle.RuleBOLAFKInjection:
		return "BOLA_FK_INJECTION", "CWE-639"
	default:
		return "UNKNOWN", ""
	}
}

func normalizeOpts(opts Options) (profile, mode, version, redaction string) {
	profile = strings.TrimSpace(opts.Profile)
	if profile == "" {
		profile = "pr-gate"
	}
	mode = strings.TrimSpace(opts.Mode)
	if mode == "" {
		mode = "read-only"
	}
	version = strings.TrimSpace(opts.ToolVersion)
	if version == "" {
		version = "0.1.0-dev"
	}
	ci := DetectCI()
	if opts.CIMode != nil {
		ci = *opts.CIMode
	}
	if ci {
		redaction = "ci-strict"
	} else {
		redaction = "local"
	}
	return profile, mode, version, redaction
}

// BuildSanitizedCurlPoC constructs a reproducible, secret-free curl command for f.
func BuildSanitizedCurlPoC(f oracle.Finding, baseURL string, cfg *config.Config) string {
	base := strings.TrimSpace(baseURL)
	if base == "" && cfg != nil {
		base = strings.TrimSpace(cfg.Target.BaseURL)
	}
	base = strings.TrimRight(base, "/")
	if base == "" {
		base = "http://TARGET"
	}

	reqPath := f.Evidence.SanitizedPath
	if reqPath == "" {
		reqPath = f.RouteTemplate
	}
	if reqPath != "" && !strings.HasPrefix(reqPath, "/") {
		reqPath = "/" + reqPath
	}
	targetURL := base + reqPath
	if f.Evidence.SanitizedQuery != "" {
		targetURL += "?" + f.Evidence.SanitizedQuery
	}

	method := f.Evidence.SanitizedMethod
	if method == "" {
		method = f.Method
	}
	if method == "" {
		method = "GET"
	}

	parts := []string{"curl", "-sS", "-X", method}
	if f.ProbeActor != "" && f.ProbeActor != "anonymous" {
		authAdded := false
		if cfg != nil {
			if actor, ok := cfg.Actors[f.ProbeActor]; ok && len(actor.Auth.Env) > 0 {
				for _, hName := range slices.Sorted(maps.Keys(actor.Auth.Env)) {
					spec := actor.Auth.Env[hName]
					if isSafeHeaderToken(hName) && isSafeDoubleQuotedValue(spec.Prefix) && validEnvNamePattern.MatchString(spec.Var) {
						parts = append(parts, "-H", fmt.Sprintf(`"%s: %s$%s"`, hName, spec.Prefix, spec.Var))
						authAdded = true
					}
				}
			}
		}
		if !authAdded {
			parts = append(parts, "-H", `"Authorization: $TENANTDIFF_PROBE_AUTH"`)
		}
	}

	if cfg != nil {
		ctxActor := f.ProbeActor
		if string(f.Evidence.ProbeContextMode) == "spoofed_source_context" {
			ctxActor = f.SourceActor
		}
		if ctxActor != "" && ctxActor != "anonymous" {
			if actor, ok := cfg.Actors[ctxActor]; ok {
				for _, k := range slices.Sorted(maps.Keys(actor.Context)) {
					if strings.EqualFold(k, "Host") {
						continue
					}
					parts = append(parts, "-H", singleQuotePOSIX(fmt.Sprintf("%s: %s", k, actor.Context[k])))
				}
			}
		}
	}

	if f.Evidence.SanitizedHost != "" {
		baseHost := ""
		if parsed, err := url.Parse(base); err == nil {
			baseHost = parsed.Host
		}
		if baseHost == "" || !strings.EqualFold(f.Evidence.SanitizedHost, baseHost) {
			parts = append(parts, "-H", singleQuotePOSIX("Host: "+f.Evidence.SanitizedHost))
		}
	}

	if method == "PUT" || method == "PATCH" {
		field := "field"
		if len(f.Evidence.LeakedFields) > 0 {
			candidate := strings.TrimPrefix(f.Evidence.LeakedFields[0], "$.")
			if idx := strings.LastIndexByte(candidate, '.'); idx >= 0 {
				candidate = candidate[idx+1:]
			}
			if isSafeHeaderToken(candidate) {
				field = candidate
			}
		}
		placeholder := "<write_canary>"
		if f.RuleID == oracle.RuleBOLAFKInjection {
			placeholder = "<source_actor_fk_id>"
		}
		parts = append(parts, "-H", singleQuotePOSIX("Content-Type: application/json"), "-d", singleQuotePOSIX(fmt.Sprintf(`{"%s":"%s"}`, field, placeholder)))
	}
	parts = append(parts, singleQuotePOSIX(targetURL))
	cmd := strings.Join(parts, " ")
	if method == "PUT" || method == "PATCH" || method == "DELETE" {
		return "[MUTATION - DO NOT RUN ON PROD] " + cmd
	}
	return cmd
}

// RenderTerminal writes the "<10s rule" executive summary, prioritized findings, diagnostics,
// and closed 100% coverage balance to w.
func RenderTerminal(w io.Writer, res oracle.RunResult, opts Options) error {
	profile, mode, version, redaction := normalizeOpts(opts)
	lines := []string{
		fmt.Sprintf("tenantdiff %s | verdict=%s exit=%d profile=%s mode=%s degraded=%t duration=%dms redaction=%s",
			version, res.Verdict, res.ExitCode, profile, mode, res.Degraded, res.DurationMs, redaction),
	}

	cards := collectPriorityFindings(res.Findings)
	if len(cards) > 0 {
		lines = append(lines, "", "Findings (prioritized: CONFIRMED then SUSPECTED):")
		for _, c := range cards {
			f := c.finding
			rName, cwe := RuleMeta(f.RuleID)
			header := fmt.Sprintf("[%s] %s (%s", f.Status, f.RuleID, rName)
			if cwe != "" {
				header += ", " + cwe
			}
			header += fmt.Sprintf(") %s %s (occurrences=%d)", f.Method, f.RouteTemplate, c.count)
			lines = append(lines, header)
			lines = append(lines, fmt.Sprintf("  actors: source=%s -> probe=%s | vector=%s context=%s | basis=%s reason=%s",
				f.SourceActor, f.ProbeActor, f.Evidence.VectorKind, f.Evidence.ProbeContextMode, f.Evidence.ConfirmBasis, f.Evidence.Reason))
			httpLine := fmt.Sprintf("  http: a1=%d probe=%d | fingerprint=%s",
				f.Evidence.A1StatusCode, f.Evidence.ProbeStatusCode, f.Fingerprint)
			if f.TestName != "" {
				httpLine += " test=" + f.TestName
			}
			lines = append(lines, httpLine)
			if len(f.Evidence.LeakedFields) > 0 {
				lines = append(lines, "  leaked_fields: "+formatLeakedFields(f.Evidence.LeakedFields, 6))
			}
			if len(f.Evidence.CanaryNames) > 0 {
				lines = append(lines, "  canaries: "+strings.Join(f.Evidence.CanaryNames, ", "))
			}
			lines = append(lines, "  poc: "+BuildSanitizedCurlPoC(f, opts.BaseURL, opts.Config))
		}
	}
	if res.Balance.Baselined > 0 {
		lines = append(lines, fmt.Sprintf("\nBaselined findings: %d (suppressed via baseline)", res.Balance.Baselined))
	}

	if len(res.IntegrityErrors) > 0 || res.CanaryAudit.DeclaredCount > 0 || !res.CanaryAudit.Passed {
		lines = append(lines, "", "Diagnostics:")
		for _, ie := range res.IntegrityErrors {
			lines = append(lines, fmt.Sprintf("  [INTEGRITY_ERROR] %s: %s", ie.Code, ie.Message))
		}
		auditLine := fmt.Sprintf("  canary_audit: matched=%d/%d passed=%t",
			res.CanaryAudit.MatchedCount, res.CanaryAudit.DeclaredCount, res.CanaryAudit.Passed)
		if len(res.CanaryAudit.MissingNames) > 0 {
			auditLine += " missing=[" + strings.Join(res.CanaryAudit.MissingNames, ", ") + "]"
		}
		if res.CanaryAudit.FailureMessage != "" {
			auditLine += " err=" + res.CanaryAudit.FailureMessage
		}
		lines = append(lines, auditLine)
	}

	b := res.Balance
	lines = append(lines, "",
		fmt.Sprintf("Coverage Balance (total=%d, 100%% accounted):", b.TotalUniqueRoutes),
		fmt.Sprintf("  evaluated=%d (CONFIRMED=%d SUSPECTED=%d PASS=%d BASELINED=%d)",
			b.Evaluated, b.Confirmed, b.Suspected, b.Pass, b.Baselined),
		fmt.Sprintf("  unverified: INCONCLUSIVE=%d SKIPPED_BUDGET=%d (unverified_ratio=%.1f%%)",
			b.Inconclusive, b.SkippedBudget, b.UnverifiedRatio*100),
		fmt.Sprintf("  excluded:   SKIPPED_EMPTY=%d SKIPPED_UNPAIRED=%d SKIPPED_POLICY=%d",
			b.SkippedEmpty, b.SkippedUnpaired, b.SkippedPolicy),
	)

	_, err := io.WriteString(w, strings.Join(lines, "\n")+"\n")
	return err
}

// RenderJSON serializes a deterministic v1.0 JSON report with sanitized PoCs to w.
func RenderJSON(w io.Writer, res oracle.RunResult, opts Options) error {
	profile, mode, version, redaction := normalizeOpts(opts)
	outRes := res
	outRes.Findings = append([]oracle.Finding(nil), res.Findings...)
	sortFindingsDeterministic(outRes.Findings)

	pocs := make(map[string]string)
	for _, f := range outRes.Findings {
		if (f.Status == oracle.StatusConfirmed || f.Status == oracle.StatusSuspected) && f.Fingerprint != "" {
			if _, exists := pocs[f.Fingerprint]; !exists {
				pocs[f.Fingerprint] = BuildSanitizedCurlPoC(f, opts.BaseURL, opts.Config)
			}
		}
	}
	if len(pocs) == 0 {
		pocs = nil
	}

	doc := JSONDocument{
		SchemaVersion: JSONSchemaVersion,
		ToolVersion:   version,
		Profile:       profile,
		Mode:          mode,
		RedactionMode: redaction,
		Result:        outRes,
		PoCs:          pocs,
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func collectPriorityFindings(findings []oracle.Finding) []aggregatedFinding {
	sorted := make([]oracle.Finding, 0, len(findings))
	for _, f := range findings {
		if f.Status == oracle.StatusConfirmed || f.Status == oracle.StatusSuspected {
			sorted = append(sorted, f)
		}
	}
	sortFindingsDeterministic(sorted)
	var out []aggregatedFinding
	idxByFP := make(map[string]int, len(sorted))
	for _, f := range sorted {
		key := f.Fingerprint
		if key == "" {
			key = fmt.Sprintf("%s|%s|%s|%s|%s", f.Status, f.RuleID, f.Method, f.RouteTemplate, f.ProbeActor)
		}
		if pos, ok := idxByFP[key]; ok {
			out[pos].count++
			continue
		}
		idxByFP[key] = len(out)
		out = append(out, aggregatedFinding{finding: f, count: 1})
	}
	return out
}

func sortFindingsDeterministic(findings []oracle.Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		ri, rj := statusRank(findings[i].Status), statusRank(findings[j].Status)
		if ri != rj {
			return ri < rj
		}
		if findings[i].RuleID != findings[j].RuleID {
			return findings[i].RuleID < findings[j].RuleID
		}
		if findings[i].Method != findings[j].Method {
			return findings[i].Method < findings[j].Method
		}
		if findings[i].RouteTemplate != findings[j].RouteTemplate {
			return findings[i].RouteTemplate < findings[j].RouteTemplate
		}
		if findings[i].ProbeActor != findings[j].ProbeActor {
			return findings[i].ProbeActor < findings[j].ProbeActor
		}
		return findings[i].Fingerprint < findings[j].Fingerprint
	})
}

func statusRank(s oracle.Status) int {
	switch s {
	case oracle.StatusConfirmed:
		return 0
	case oracle.StatusSuspected:
		return 1
	case oracle.StatusBaselined:
		return 2
	case oracle.StatusInconclusive:
		return 3
	case oracle.StatusPass:
		return 4
	default:
		return 5
	}
}

func formatLeakedFields(fields []string, maxShow int) string {
	if len(fields) <= maxShow {
		return strings.Join(fields, ", ")
	}
	return fmt.Sprintf("%s (+%d more)", strings.Join(fields[:maxShow], ", "), len(fields)-maxShow)
}

func singleQuotePOSIX(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func isSafeHeaderToken(s string) bool {
	return s != "" && !strings.ContainsAny(s, "\r\n:\"'$`\\")
}

func isSafeDoubleQuotedValue(s string) bool {
	return !strings.ContainsAny(s, "\r\n\"$`\\")
}
