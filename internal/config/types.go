// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Canonical v0.1 defaults and limits from docs/design/02-contracts-and-schemas.md.
const (
	SupportedSchemaVersion      = 1
	DefaultMaxInconclusiveRatio = 0.20
	DefaultAcquireTimeoutSec    = 15
	MaxAcquireTimeoutSec        = 60
	DefaultMaxRefreshes         = 3
	MaxAllowedRefreshes         = 20
	DefaultBaselinePath         = "tenantdiff.baseline.json"
	DefaultActorRole            = "default"
	MinCanaryLength             = 6
	MaxWriteCanaryLength        = 64
	MaxActorIDLength            = 64
	MaxBaselineReasonLength     = 240
	MinBaselineReasonLength     = 8
)

// Config models the root tenantdiff.yaml v1.0 schema.
type Config struct {
	SchemaVersion int                    `yaml:"schema_version"`
	Target        TargetConfig           `yaml:"target"`
	Actors        map[string]ActorConfig `yaml:"actors"`
	TenantContext TenantContextConfig    `yaml:"tenant_context"`
	Canaries      map[string][]Canary    `yaml:"canaries"`
	Policy        PolicyConfig           `yaml:"policy"`
	Mutations     MutationsConfig        `yaml:"mutations"`
}

// MutationsConfig configures v0.2 write-side probing hints such as additional FK/owner field names.
type MutationsConfig struct {
	FKFields []string `yaml:"fk_fields"`
}

// TargetConfig configures the target HTTP API under test.
type TargetConfig struct {
	BaseURL     string `yaml:"base_url"`
	Ephemeral   bool   `yaml:"ephemeral"`
	WriteCanary string `yaml:"write_canary"`
}

// ActorConfig defines one logical identity and its non-secret tenancy context.
type ActorConfig struct {
	Tenant    string            `yaml:"tenant"`
	Role      string            `yaml:"role"`
	BaseURL   string            `yaml:"base_url"`
	Context   map[string]string `yaml:"context"`
	Auth      AuthConfig        `yaml:"auth"`
	VerifyURL string            `yaml:"verify_url"`
}

// AuthConfig configures v0.1/v0.2 credential loading, mid-flight refresh, and session mode.
type AuthConfig struct {
	Env                   map[string]EnvHeaderSpec `yaml:"env"`
	Acquire               []string                 `yaml:"acquire"`
	AcquireTimeoutSeconds int                      `yaml:"acquire_timeout_seconds"`
	Refresh               []string                 `yaml:"refresh"`
	RefreshTimeoutSeconds int                      `yaml:"refresh_timeout_seconds"`
	MaxRefreshes          int                      `yaml:"max_refreshes"`
	SessionMode           string                   `yaml:"session_mode"`
	CSRF                  *CSRFConfig              `yaml:"csrf"`
}

// CSRFConfig configures opt-in dynamic cookie-to-header CSRF propagation in cookie_jar mode.
type CSRFConfig struct {
	CookieName   string `yaml:"cookie_name"`
	HeaderName   string `yaml:"header_name"`
	BootstrapURL string `yaml:"bootstrap_url"`
}

// EnvHeaderSpec binds an HTTP header name to an environment variable and optional prefix.
type EnvHeaderSpec struct {
	Var    string `yaml:"var"`
	Prefix string `yaml:"prefix"`
}

// TenantContextConfig declares explicit tenant identifiers/slots for O(1) Hybrid-Swap.
type TenantContextConfig struct {
	Headers   []string                     `yaml:"headers"`
	QueryKeys []string                     `yaml:"query_keys"`
	PathSlots []string                     `yaml:"path_slots"`
	Values    map[string]map[string]string `yaml:"values"`
}

// Canary represents a private or admin-only marker belonging to an actor's seeded data.
// It unmarshals from either a plain string or an object {name, value, scope}.
type Canary struct {
	Name  string `yaml:"name"`
	Value string `yaml:"value"`
	Scope string `yaml:"scope"`
}

// UnmarshalYAML accepts both scalar strings and structured canary mappings.
func (c *Canary) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.ScalarNode:
		if value.Tag != "!!str" && value.Tag != "" {
			return fmt.Errorf("canary scalar must be a string, got %s", value.Tag)
		}
		c.Value = value.Value
		c.Scope = "private"
		return nil
	case yaml.MappingNode:
		type rawCanary struct {
			Name  string `yaml:"name"`
			Value string `yaml:"value"`
			Scope string `yaml:"scope"`
		}
		var rc rawCanary
		// Decode via strict sub-decoder so unknown keys inside a canary object fail fast.
		var rawBytes []byte
		rawBytes, err := yaml.Marshal(value)
		if err != nil {
			return err
		}
		dec := yaml.NewDecoder(strings.NewReader(string(rawBytes)))
		dec.KnownFields(true)
		if err := dec.Decode(&rc); err != nil {
			return err
		}
		c.Name = rc.Name
		c.Value = rc.Value
		c.Scope = rc.Scope
		return nil
	default:
		return fmt.Errorf("canary entry must be a string or mapping")
	}
}

// PolicyConfig configures shared routes, explicit admin-only routes, baseline, and health thresholds.
type PolicyConfig struct {
	SharedEndpoints     []string `yaml:"shared_endpoints"`
	AdminOnly           []string `yaml:"admin_only"`
	RoleHierarchy       []string `yaml:"role_hierarchy"`
	Baseline            string   `yaml:"baseline"`
	MaxInconclusiveRatio *float64 `yaml:"max_inconclusive_ratio"`
}

// EffectiveMaxInconclusiveRatio returns the configured ratio or the v0.1 default (0.20).
func (c *Config) EffectiveMaxInconclusiveRatio() float64 {
	if c == nil || c.Policy.MaxInconclusiveRatio == nil {
		return DefaultMaxInconclusiveRatio
	}
	return *c.Policy.MaxInconclusiveRatio
}

// TotalDeclaredCanaries returns the total number of canary entries declared across all actors.
func (c *Config) TotalDeclaredCanaries() int {
	if c == nil {
		return 0
	}
	total := 0
	for _, list := range c.Canaries {
		total += len(list)
	}
	return total
}

// RuntimeOptions supplies CLI and environment context for ValidateRuntime.
type RuntimeOptions struct {
	HasTraceB           bool
	AllowMutations      bool
	AllowUnverifiedAuth bool
	SourceActor         string
	BaseURLOverride     string
	EnvLookup           func(string) (string, bool)
}
