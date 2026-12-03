// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/TheZen46/tenantdiff/internal/oracle"
)

const (
	// SARIFSchemaURI is the canonical SARIF 2.1.0 JSON schema URI.
	SARIFSchemaURI = "https://json.schemastore.org/sarif-2.1.0.json"
	// SARIFVersion identifies the SARIF specification version emitted by RenderSARIF.
	SARIFVersion = "2.1.0"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Results     []sarifResult     `json:"results"`
	Invocations []sarifInvocation `json:"invocations,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	ShortDescription sarifMessage   `json:"shortDescription"`
	DefaultConfig    sarifRuleCfg   `json:"defaultConfiguration"`
	Properties       map[string]any `json:"properties,omitempty"`
}

type sarifRuleCfg struct {
	Level string `json:"level"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

type sarifInvocation struct {
	ExecutionSuccessful        bool                `json:"executionSuccessful"`
	ToolExecutionNotifications []sarifNotification `json:"toolExecutionNotifications,omitempty"`
}

type sarifNotification struct {
	Level      string            `json:"level"`
	Message    sarifMessage      `json:"message"`
	Properties map[string]string `json:"properties,omitempty"`
}

// ComputeSARIFPartialFingerprint hashes ONLY (method, route_template, attack_vector, actor_pair)
// so distinct alerts anchored to tenantdiff.yaml:1 never collapse in GitHub Code Scanning.
func ComputeSARIFPartialFingerprint(f oracle.Finding) string {
	method := strings.ToUpper(strings.TrimSpace(f.Method))
	attackVector := string(f.RuleID) + ":" + string(f.Evidence.ProbeContextMode)
	actorPair := f.SourceActor + "->" + f.ProbeActor
	raw := strings.Join([]string{method, f.RouteTemplate, attackVector, actorPair}, "\x00")
	sum := sha256.Sum256([]byte(raw))
	return "tdsarifv1:" + hex.EncodeToString(sum[:16])
}

// RenderSARIF serializes a secret-free SARIF 2.1.0 document containing CONFIRMED (error)
// and SUSPECTED (warning) findings anchored at ConfigPath:1.
func RenderSARIF(w io.Writer, res oracle.RunResult, opts Options) error {
	_, _, version, _ := normalizeOpts(opts)
	uri := normalizeSARIFURI(opts.ConfigPath)

	cards := collectPriorityFindings(res.Findings)
	confirmedOnly := strings.EqualFold(strings.TrimSpace(opts.SARIFMinSeverity), "confirmed")
	results := make([]sarifResult, 0, len(cards))
	for _, c := range cards {
		f := c.finding
		if confirmedOnly && f.Status != oracle.StatusConfirmed {
			continue
		}
		ruleID := f.RuleID
		if ruleID == "" {
			ruleID = oracle.RuleBOLARead
		}
		level := "warning"
		if f.Status == oracle.StatusConfirmed {
			level = "error"
		}
		poc := BuildSanitizedCurlPoC(f, opts.BaseURL, opts.Config)
		msg := buildSARIFMessage(f, poc)
		props := map[string]any{
			"status":               string(f.Status),
			"confirm_basis":        string(f.Evidence.ConfirmBasis),
			"reason":               f.Evidence.Reason,
			"method":               f.Method,
			"route_template":       f.RouteTemplate,
			"source_actor":         f.SourceActor,
			"probe_actor":          f.ProbeActor,
			"probe_context_mode":   string(f.Evidence.ProbeContextMode),
			"vector_kind":          string(f.Evidence.VectorKind),
			"leaked_fields":        f.Evidence.LeakedFields,
			"canary_names":         f.Evidence.CanaryNames,
			"baseline_fingerprint": f.Fingerprint,
			"sanitized_poc":        poc,
			"occurrences":          c.count,
		}
		results = append(results, sarifResult{
			RuleID:  string(ruleID),
			Level:   level,
			Message: sarifMessage{Text: msg},
			Locations: []sarifLocation{{
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: uri},
					Region:           sarifRegion{StartLine: 1},
				},
			}},
			PartialFingerprints: map[string]string{
				"tenantdiff/v1": ComputeSARIFPartialFingerprint(f),
			},
			Properties: props,
		})
	}

	var notes []sarifNotification
	for _, ie := range res.IntegrityErrors {
		notes = append(notes, sarifNotification{
			Level:      "error",
			Message:    sarifMessage{Text: fmt.Sprintf("[%s] %s", ie.Code, ie.Message)},
			Properties: map[string]string{"code": ie.Code},
		})
	}
	if !res.CanaryAudit.Passed && res.CanaryAudit.FailureCode != "" {
		notes = append(notes, sarifNotification{
			Level:      "error",
			Message:    sarifMessage{Text: fmt.Sprintf("[%s] %s", res.CanaryAudit.FailureCode, res.CanaryAudit.FailureMessage)},
			Properties: map[string]string{"code": res.CanaryAudit.FailureCode},
		})
	}

	doc := sarifLog{
		Schema:  SARIFSchemaURI,
		Version: SARIFVersion,
		Runs: []sarifRun{{
			Tool: sarifTool{
				Driver: sarifDriver{
					Name:           "tenantdiff",
					Version:        version,
					InformationURI: "https://github.com/TheZen46/tenantdiff",
					Rules:          buildSARIFRules(),
				},
			},
			Results: results,
			Invocations: []sarifInvocation{{
				ExecutionSuccessful:        res.ExitCode != 2,
				ToolExecutionNotifications: notes,
			}},
		}},
	}

	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func buildSARIFRules() []sarifRule {
	ids := []oracle.RuleID{
		oracle.RuleBOLARead,
		oracle.RuleBOLAPartialLeak,
		oracle.RuleBOLAUnauth,
		oracle.RuleBFLAAction,
		oracle.RuleBOLAMutation,
		oracle.RuleBOLAFKInjection,
	}
	rules := make([]sarifRule, 0, len(ids))
	for _, id := range ids {
		name, cwe := RuleMeta(id)
		cweTag := "external/cwe/" + strings.ToLower(cwe)
		rules = append(rules, sarifRule{
			ID:               string(id),
			Name:             name,
			ShortDescription: sarifMessage{Text: fmt.Sprintf("%s (%s)", name, cwe)},
			DefaultConfig:    sarifRuleCfg{Level: "error"},
			Properties:       map[string]any{"tags": []string{"security", cweTag}},
		})
	}
	return rules
}

func buildSARIFMessage(f oracle.Finding, poc string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[%s] %s %s %s (%s -> %s, reason=%s",
		f.Status, f.RuleID, f.Method, f.RouteTemplate, f.SourceActor, f.ProbeActor, f.Evidence.Reason)
	if f.Evidence.ConfirmBasis != "" {
		fmt.Fprintf(&b, ", basis=%s", f.Evidence.ConfirmBasis)
	}
	b.WriteByte(')')
	if len(f.Evidence.LeakedFields) > 0 {
		b.WriteString(" | leaked_fields: ")
		b.WriteString(formatLeakedFields(f.Evidence.LeakedFields, 6))
	}
	if len(f.Evidence.CanaryNames) > 0 {
		b.WriteString(" | canaries: ")
		b.WriteString(strings.Join(f.Evidence.CanaryNames, ", "))
	}
	b.WriteString(" | poc: ")
	b.WriteString(poc)
	return b.String()
}

func normalizeSARIFURI(cfgPath string) string {
	p := strings.TrimSpace(cfgPath)
	if p == "" {
		return "tenantdiff.yaml"
	}
	p = filepath.ToSlash(p)
	p = strings.TrimPrefix(p, "./")
	return p
}
