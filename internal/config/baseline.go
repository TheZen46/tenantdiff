// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

var baselineFingerprintPattern = regexp.MustCompile(`^tdv1:[0-9a-f]{32}$`)

// Baseline models tenantdiff.baseline.json (schema v1.0).
type Baseline struct {
	SchemaVersion int             `json:"schema_version"`
	Entries       []BaselineEntry `json:"entries"`
	byFingerprint map[string]BaselineEntry
}

// BaselineEntry suppresses one exact finding fingerprint with an explicit audit reason.
type BaselineEntry struct {
	Fingerprint      string   `json:"fingerprint"`
	RuleID           string   `json:"rule_id"`
	Method           string   `json:"method"`
	RouteTemplate    string   `json:"route_template"`
	SourceActor      string   `json:"source_actor"`
	ProbeActor       string   `json:"probe_actor"`
	ProbeContextMode string   `json:"probe_context_mode"`
	LeakedFields     []string `json:"leaked_fields"`
	Reason           string   `json:"reason"`
	CreatedAt        string   `json:"created_at"`
}

// LoadBaseline loads and validates tenantdiff.baseline.json.
// If the file does not exist, it returns a valid empty baseline per v0.1 contract.
func LoadBaseline(path string) (*Baseline, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &Baseline{
				SchemaVersion: SupportedSchemaVersion,
				Entries:       nil,
				byFingerprint: make(map[string]BaselineEntry),
			}, nil
		}
		return nil, fmt.Errorf("read baseline %q: %w", path, err)
	}
	return ParseBaseline(data)
}

// ParseBaseline parses and validates baseline JSON bytes, rejecting v0.2+ fields (expires_at)
// and unknown keys.
func ParseBaseline(data []byte) (*Baseline, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, ValidationErrors{{
			Code:    ErrCodeBaselineInvalid,
			Field:   "root",
			Message: "baseline file is empty",
		}}
	}

	// Inspect raw JSON keys first to emit an explicit v0.2 rejection for expires_at.
	var rawRoot struct {
		Entries []map[string]json.RawMessage `json:"entries"`
	}
	if err := json.Unmarshal(data, &rawRoot); err == nil {
		for idx, item := range rawRoot.Entries {
			if _, hasExpires := item["expires_at"]; hasExpires {
				return nil, ValidationErrors{{
					Code:    ErrCodeV02FieldRejected,
					Field:   fmt.Sprintf("entries[%d].expires_at", idx),
					Message: "baseline expires_at expiration is deferred to v0.2+",
				}}
			}
		}
	}

	var b Baseline
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return nil, ValidationErrors{{
			Code:    ErrCodeBaselineInvalid,
			Field:   "root",
			Message: err.Error(),
		}}
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, ValidationErrors{{
			Code:    ErrCodeBaselineInvalid,
			Field:   "root",
			Message: "unexpected trailing JSON content",
		}}
	}

	if err := b.validate(); err != nil {
		return nil, err
	}
	return &b, nil
}

func (b *Baseline) validate() error {
	var errs ValidationErrors
	if b.SchemaVersion != SupportedSchemaVersion {
		errs = append(errs, ValidationError{
			Code:    ErrCodeBaselineInvalid,
			Field:   "schema_version",
			Message: fmt.Sprintf("must be %d, got %d", SupportedSchemaVersion, b.SchemaVersion),
		})
	}

	b.byFingerprint = make(map[string]BaselineEntry, len(b.Entries))
	for i, e := range b.Entries {
		prefix := fmt.Sprintf("entries[%d]", i)
		if !baselineFingerprintPattern.MatchString(e.Fingerprint) {
			errs = append(errs, ValidationError{
				Code:    ErrCodeBaselineInvalid,
				Field:   prefix + ".fingerprint",
				Message: "must match ^tdv1:[0-9a-f]{32}$",
			})
		} else if _, dup := b.byFingerprint[e.Fingerprint]; dup {
			errs = append(errs, ValidationError{
				Code:    ErrCodeBaselineDuplicate,
				Field:   prefix + ".fingerprint",
				Message: fmt.Sprintf("duplicate fingerprint %q", e.Fingerprint),
			})
		} else {
			b.byFingerprint[e.Fingerprint] = e
		}

		if strings.TrimSpace(e.RuleID) == "" {
			errs = append(errs, ValidationError{Code: ErrCodeBaselineInvalid, Field: prefix + ".rule_id", Message: "is required"})
		}
		if strings.TrimSpace(e.Method) == "" {
			errs = append(errs, ValidationError{Code: ErrCodeBaselineInvalid, Field: prefix + ".method", Message: "is required"})
		}
		if strings.TrimSpace(e.RouteTemplate) == "" {
			errs = append(errs, ValidationError{Code: ErrCodeBaselineInvalid, Field: prefix + ".route_template", Message: "is required"})
		}
		if strings.TrimSpace(e.SourceActor) == "" {
			errs = append(errs, ValidationError{Code: ErrCodeBaselineInvalid, Field: prefix + ".source_actor", Message: "is required"})
		}
		if strings.TrimSpace(e.ProbeActor) == "" {
			errs = append(errs, ValidationError{Code: ErrCodeBaselineInvalid, Field: prefix + ".probe_actor", Message: "is required"})
		}
		if e.ProbeContextMode != "native_context" && e.ProbeContextMode != "spoofed_source_context" {
			errs = append(errs, ValidationError{
				Code:    ErrCodeBaselineInvalid,
				Field:   prefix + ".probe_context_mode",
				Message: "must be 'native_context' or 'spoofed_source_context'",
			})
		}
		if e.LeakedFields == nil {
			errs = append(errs, ValidationError{
				Code:    ErrCodeBaselineInvalid,
				Field:   prefix + ".leaked_fields",
				Message: "must be an array (use [] when empty)",
			})
		}
		reasonLen := len([]rune(strings.TrimSpace(e.Reason)))
		if reasonLen < MinBaselineReasonLength || reasonLen > MaxBaselineReasonLength {
			errs = append(errs, ValidationError{
				Code:    ErrCodeBaselineInvalid,
				Field:   prefix + ".reason",
				Message: fmt.Sprintf("must be between %d and %d characters", MinBaselineReasonLength, MaxBaselineReasonLength),
			})
		}
		if _, err := time.Parse(time.RFC3339, e.CreatedAt); err != nil {
			errs = append(errs, ValidationError{
				Code:    ErrCodeBaselineInvalid,
				Field:   prefix + ".created_at",
				Message: "must be valid RFC3339 UTC timestamp",
			})
		}
	}

	if len(errs) > 0 {
		return errs
	}
	return nil
}

// Lookup returns the baseline entry matching fingerprint, if present.
func (b *Baseline) Lookup(fingerprint string) (BaselineEntry, bool) {
	if b == nil || b.byFingerprint == nil {
		return BaselineEntry{}, false
	}
	e, ok := b.byFingerprint[fingerprint]
	return e, ok
}

// ComputeBaselineFingerprint computes the deterministic 7-component tdv1: SHA-256 fingerprint
// specified in docs/design/02-contracts-and-schemas.md §5.1.
func ComputeBaselineFingerprint(ruleID, method, routeTemplate, sourceActor, probeActor, contextMode string, leakedFields []string) string {
	canonicalFields := canonicalizeFieldList(leakedFields)
	parts := []string{
		strings.TrimSpace(ruleID),
		strings.ToUpper(strings.TrimSpace(method)),
		strings.TrimSpace(routeTemplate),
		strings.TrimSpace(sourceActor),
		strings.TrimSpace(probeActor),
		strings.TrimSpace(contextMode),
		strings.Join(canonicalFields, "\x1f"),
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return "tdv1:" + hex.EncodeToString(sum[:16])
}

func canonicalizeFieldList(fields []string) []string {
	if len(fields) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(fields))
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		trimmed := strings.TrimSpace(f)
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; !ok {
			seen[trimmed] = struct{}{}
			out = append(out, trimmed)
		}
	}
	sort.Strings(out)
	return out
}

// WriteBaseline validates b and writes it deterministically with 0600 permissions.
func WriteBaseline(path string, b *Baseline) error {
	if b == nil {
		return ValidationErrors{{
			Code:    ErrCodeBaselineInvalid,
			Field:   "root",
			Message: "baseline is nil",
		}}
	}
	out := Baseline{
		SchemaVersion: SupportedSchemaVersion,
		Entries:       append([]BaselineEntry(nil), b.Entries...),
	}
	if out.Entries == nil {
		out.Entries = []BaselineEntry{}
	}
	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return fmt.Errorf("encode baseline: %w", err)
	}
	data = append(data, '\n')
	if _, err := ParseBaseline(data); err != nil {
		return err
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write baseline %q: %w", path, err)
	}
	return nil
}

// VerifyBaseline partitions baseline entries into active matches and stale entries absent from active.
func VerifyBaseline(b *Baseline, active map[string]struct{}) (matched, stale []BaselineEntry) {
	if b == nil {
		return nil, nil
	}
	for _, e := range b.Entries {
		if _, ok := active[e.Fingerprint]; ok {
			matched = append(matched, e)
		} else {
			stale = append(stale, e)
		}
	}
	return matched, stale
}

// PruneBaseline returns a new validated Baseline containing only entries present in active
// and the number of stale entries removed.
func PruneBaseline(b *Baseline, active map[string]struct{}) (*Baseline, int) {
	matched, stale := VerifyBaseline(b, active)
	if matched == nil {
		matched = []BaselineEntry{}
	}
	pruned := &Baseline{
		SchemaVersion: SupportedSchemaVersion,
		Entries:       matched,
		byFingerprint: make(map[string]BaselineEntry, len(matched)),
	}
	for _, e := range matched {
		pruned.byFingerprint[e.Fingerprint] = e
	}
	return pruned, len(stale)
}
