// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"fmt"
	"strings"
)

// Standard exit-2 validation error codes defined by the v0.1 contract.
const (
	ErrCodeSchemaInvalid            = "CONFIG_SCHEMA_INVALID"
	ErrCodeV02FieldRejected         = "CONFIG_V02_FIELD_REJECTED"
	ErrCodeSecretInConfig           = "SECRET_IN_CONFIG"
	ErrCodeInsufficientOracleInput  = "INSUFFICIENT_ORACLE_INPUT"
	ErrCodeMissingVerifyURL         = "MISSING_VERIFY_URL"
	ErrCodeMutationsRequireTraceB   = "MUTATIONS_REQUIRE_TRACE_B"
	ErrCodeMutationsUnsafeTarget    = "MUTATIONS_UNSAFE_TARGET"
	ErrCodeMissingAuthEnv           = "MISSING_AUTH_ENV"
	ErrCodeBaselineInvalid          = "BASELINE_INVALID"
	ErrCodeBaselineDuplicate        = "BASELINE_DUPLICATE_FINGERPRINT"
)

// ValidationError represents a deterministic configuration or baseline violation.
type ValidationError struct {
	Code    string
	Field   string
	Message string
}

func (e ValidationError) Error() string {
	if e.Field == "" {
		return fmt.Sprintf("[%s] %s", e.Code, e.Message)
	}
	return fmt.Sprintf("[%s] %s: %s", e.Code, e.Field, e.Message)
}

// ValidationErrors aggregates multiple ValidationError instances.
type ValidationErrors []ValidationError

func (errs ValidationErrors) Error() string {
	if len(errs) == 0 {
		return ""
	}
	var b strings.Builder
	for i, e := range errs {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(e.Error())
	}
	return b.String()
}

// HasCode reports whether err is or contains a ValidationError with the given code.
func HasCode(err error, code string) bool {
	if err == nil {
		return false
	}
	var single ValidationError
	if errors.As(err, &single) && single.Code == code {
		return true
	}
	var multi ValidationErrors
	if errors.As(err, &multi) {
		for _, e := range multi {
			if e.Code == code {
				return true
			}
		}
	}
	return false
}
