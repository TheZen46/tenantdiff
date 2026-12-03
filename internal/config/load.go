// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

var actorIDPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

// bannedContextHeaders mirrors the Secret-Tripwire header denylist so credentials
// cannot be smuggled into actors.<id>.context.
var bannedContextHeaders = map[string]struct{}{
	"authorization":       {},
	"proxy-authorization": {},
	"cookie":              {},
	"set-cookie":          {},
	"set-cookie2":         {},
	"x-api-key":           {},
	"api-key":             {},
	"x-auth-token":        {},
	"x-access-token":      {},
	"x-session-token":     {},
	"x-csrf-token":        {},
	"x-xsrf-token":        {},
	"csrf-token":          {},
	"x-amz-security-token": {},
	"x-amz-signature":     {},
	"dpop":                {},
}

// LoadConfig reads, parses, normalizes, and statically validates a tenantdiff.yaml file.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	return ParseConfig(data)
}

// ParseConfig parses YAML bytes, rejects v0.2+ fields and unknown keys, applies defaults,
// and executes static validation.
func ParseConfig(data []byte) (*Config, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, ValidationErrors{{
			Code:    ErrCodeSchemaInvalid,
			Field:   "root",
			Message: "configuration file is empty",
		}}
	}

	var ast yaml.Node
	if err := yaml.Unmarshal(data, &ast); err != nil {
		return nil, ValidationErrors{{
			Code:    ErrCodeSchemaInvalid,
			Field:   "root",
			Message: fmt.Sprintf("invalid YAML syntax: %v", err),
		}}
	}
	if v02Errs := detectV02Fields(&ast); len(v02Errs) > 0 {
		return nil, v02Errs
	}

	var cfg Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, ValidationErrors{{
			Code:    ErrCodeSchemaInvalid,
			Field:   "root",
			Message: err.Error(),
		}}
	}
	// Ensure no trailing second YAML document exists.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, ValidationErrors{{
			Code:    ErrCodeSchemaInvalid,
			Field:   "root",
			Message: "multiple YAML documents are not supported",
		}}
	}

	cfg.applyDefaults()
	if err := cfg.ValidateStatic(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func detectV02Fields(root *yaml.Node) ValidationErrors {
	if root == nil || root.Kind != yaml.DocumentNode || len(root.Content) == 0 {
		return nil
	}
	top := root.Content[0]
	if top.Kind != yaml.MappingNode {
		return nil
	}

	var errs ValidationErrors
	for i := 0; i+1 < len(top.Content); i += 2 {
		key := top.Content[i].Value
		val := top.Content[i+1]
		switch key {
		case "profiles":
			errs = append(errs, ValidationError{
				Code:    ErrCodeV02FieldRejected,
				Field:   "profiles",
				Message: "custom YAML profiles are excluded in v0.1 (use built-in CLI presets 'pr-gate' or 'nightly-deep')",
			})
		case "target":
			if val.Kind == yaml.MappingNode && mappingHasKey(val, "openapi") {
				errs = append(errs, ValidationError{
					Code:    ErrCodeV02FieldRejected,
					Field:   "target.openapi",
					Message: "OpenAPI ingestion is deferred beyond v0.2 (use route_hint in trace.jsonl)",
				})
			}
		}
	}
	return errs
}

func mappingHasKey(m *yaml.Node, target string) bool {
	return mappingValue(m, target) != nil
}

func mappingValue(m *yaml.Node, target string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == target {
			return m.Content[i+1]
		}
	}
	return nil
}

func (c *Config) applyDefaults() {
	if c.Policy.Baseline == "" {
		c.Policy.Baseline = DefaultBaselinePath
	}
	if c.Policy.MaxInconclusiveRatio == nil {
		ratio := DefaultMaxInconclusiveRatio
		c.Policy.MaxInconclusiveRatio = &ratio
	}
	for id, actor := range c.Actors {
		if strings.TrimSpace(actor.Role) == "" {
			actor.Role = DefaultActorRole
		}
		if len(actor.Auth.Acquire) > 0 && actor.Auth.AcquireTimeoutSeconds == 0 {
			actor.Auth.AcquireTimeoutSeconds = DefaultAcquireTimeoutSec
		}
		if len(actor.Auth.Refresh) > 0 {
			if actor.Auth.RefreshTimeoutSeconds == 0 {
				actor.Auth.RefreshTimeoutSeconds = DefaultAcquireTimeoutSec
			}
			if actor.Auth.MaxRefreshes == 0 {
				actor.Auth.MaxRefreshes = DefaultMaxRefreshes
			}
		}
		actor.Auth.SessionMode = strings.ToLower(strings.TrimSpace(actor.Auth.SessionMode))
		if actor.Auth.SessionMode == "" && actor.Auth.CSRF != nil {
			actor.Auth.SessionMode = "cookie_jar"
		}
		c.Actors[id] = actor
	}
	for actorID, list := range c.Canaries {
		for i := range list {
			if strings.TrimSpace(list[i].Scope) == "" {
				list[i].Scope = "private"
			}
		}
		c.Canaries[actorID] = list
	}
}

// ValidateStatic validates all structural and security invariants independent of runtime flags.
func (c *Config) ValidateStatic() error {
	var errs ValidationErrors

	if c.SchemaVersion != SupportedSchemaVersion {
		errs = append(errs, ValidationError{
			Code:    ErrCodeSchemaInvalid,
			Field:   "schema_version",
			Message: fmt.Sprintf("must be %d, got %d", SupportedSchemaVersion, c.SchemaVersion),
		})
	}

	if err := validateHTTPURL(c.Target.BaseURL, true); err != nil {
		errs = append(errs, ValidationError{
			Code:    ErrCodeSchemaInvalid,
			Field:   "target.base_url",
			Message: err.Error(),
		})
	}

	if c.Target.WriteCanary != "" {
		if len(c.Target.WriteCanary) > MaxWriteCanaryLength || !isPrintableASCII(c.Target.WriteCanary) {
			errs = append(errs, ValidationError{
				Code:    ErrCodeSchemaInvalid,
				Field:   "target.write_canary",
				Message: fmt.Sprintf("must be printable ASCII with max length %d", MaxWriteCanaryLength),
			})
		}
	}

	errs = append(errs, c.validateActors()...)
	errs = append(errs, c.validateTenantContext()...)
	errs = append(errs, c.validateCanaries()...)
	errs = append(errs, c.validatePolicy()...)
	errs = append(errs, c.validateMutations()...)

	if len(errs) > 0 {
		return errs
	}
	return nil
}

func (c *Config) validateActors() ValidationErrors {
	var errs ValidationErrors
	if len(c.Actors) < 2 {
		errs = append(errs, ValidationError{
			Code:    ErrCodeSchemaInvalid,
			Field:   "actors",
			Message: "at least 2 actors must be configured",
		})
	}

	actorIDs := make([]string, 0, len(c.Actors))
	for id := range c.Actors {
		actorIDs = append(actorIDs, id)
	}
	sort.Strings(actorIDs)

	tenants := make(map[string]struct{})
	roles := make(map[string]struct{})
	for _, id := range actorIDs {
		actor := c.Actors[id]
		if id == "anonymous" {
			errs = append(errs, ValidationError{
				Code:    ErrCodeSchemaInvalid,
				Field:   "actors.anonymous",
				Message: "'anonymous' is a reserved built-in actor and cannot be redefined",
			})
			continue
		}
		if !actorIDPattern.MatchString(id) {
			errs = append(errs, ValidationError{
				Code:    ErrCodeSchemaInvalid,
				Field:   fmt.Sprintf("actors.%s", id),
				Message: "actor id must match ^[a-zA-Z0-9_-]{1,64}$",
			})
		}
		if strings.TrimSpace(actor.Tenant) == "" {
			errs = append(errs, ValidationError{
				Code:    ErrCodeSchemaInvalid,
				Field:   fmt.Sprintf("actors.%s.tenant", id),
				Message: "tenant is required",
			})
		} else {
			tenants[actor.Tenant] = struct{}{}
		}
		roles[actor.Role] = struct{}{}

		if actor.BaseURL != "" {
			if err := validateHTTPURL(actor.BaseURL, true); err != nil {
				errs = append(errs, ValidationError{
					Code:    ErrCodeSchemaInvalid,
					Field:   fmt.Sprintf("actors.%s.base_url", id),
					Message: err.Error(),
				})
			}
		}

		for hName := range actor.Context {
			if _, banned := bannedContextHeaders[strings.ToLower(strings.TrimSpace(hName))]; banned {
				errs = append(errs, ValidationError{
					Code:    ErrCodeSecretInConfig,
					Field:   fmt.Sprintf("actors.%s.context.%s", id, hName),
					Message: "authentication/secret headers are forbidden in context (use auth.env or auth.acquire)",
				})
			}
		}

		hasEnv := len(actor.Auth.Env) > 0
		hasAcquire := len(actor.Auth.Acquire) > 0
		switch {
		case hasEnv && hasAcquire:
			errs = append(errs, ValidationError{
				Code:    ErrCodeSchemaInvalid,
				Field:   fmt.Sprintf("actors.%s.auth", id),
				Message: "auth.env and auth.acquire are mutually exclusive",
			})
		case !hasEnv && !hasAcquire:
			errs = append(errs, ValidationError{
				Code:    ErrCodeSchemaInvalid,
				Field:   fmt.Sprintf("actors.%s.auth", id),
				Message: "either auth.env or auth.acquire must be configured",
			})
		}

		if hasEnv {
			for hName, spec := range actor.Auth.Env {
				if strings.TrimSpace(hName) == "" {
					errs = append(errs, ValidationError{
						Code:    ErrCodeSchemaInvalid,
						Field:   fmt.Sprintf("actors.%s.auth.env", id),
						Message: "header name cannot be empty",
					})
				}
				if strings.TrimSpace(spec.Var) == "" {
					errs = append(errs, ValidationError{
						Code:    ErrCodeSchemaInvalid,
						Field:   fmt.Sprintf("actors.%s.auth.env.%s.var", id, hName),
						Message: "environment variable name is required",
					})
				}
			}
		}

		if hasAcquire {
			for idx, arg := range actor.Auth.Acquire {
				if strings.TrimSpace(arg) == "" {
					errs = append(errs, ValidationError{
						Code:    ErrCodeSchemaInvalid,
						Field:   fmt.Sprintf("actors.%s.auth.acquire[%d]", id, idx),
						Message: "acquire argv element cannot be empty",
					})
				}
			}
			if actor.Auth.AcquireTimeoutSeconds < 1 || actor.Auth.AcquireTimeoutSeconds > MaxAcquireTimeoutSec {
				errs = append(errs, ValidationError{
					Code:    ErrCodeSchemaInvalid,
					Field:   fmt.Sprintf("actors.%s.auth.acquire_timeout_seconds", id),
					Message: fmt.Sprintf("must be between 1 and %d", MaxAcquireTimeoutSec),
				})
			}
		} else if actor.Auth.AcquireTimeoutSeconds != 0 {
			errs = append(errs, ValidationError{
				Code:    ErrCodeSchemaInvalid,
				Field:   fmt.Sprintf("actors.%s.auth.acquire_timeout_seconds", id),
				Message: "can only be set when auth.acquire is configured",
			})
		}

		if len(actor.Auth.Refresh) > 0 {
			for idx, arg := range actor.Auth.Refresh {
				if strings.TrimSpace(arg) == "" {
					errs = append(errs, ValidationError{
						Code:    ErrCodeSchemaInvalid,
						Field:   fmt.Sprintf("actors.%s.auth.refresh[%d]", id, idx),
						Message: "refresh argv element cannot be empty",
					})
				}
			}
			if actor.Auth.RefreshTimeoutSeconds < 1 || actor.Auth.RefreshTimeoutSeconds > MaxAcquireTimeoutSec {
				errs = append(errs, ValidationError{
					Code:    ErrCodeSchemaInvalid,
					Field:   fmt.Sprintf("actors.%s.auth.refresh_timeout_seconds", id),
					Message: fmt.Sprintf("must be between 1 and %d", MaxAcquireTimeoutSec),
				})
			}
			if actor.Auth.MaxRefreshes < 1 || actor.Auth.MaxRefreshes > MaxAllowedRefreshes {
				errs = append(errs, ValidationError{
					Code:    ErrCodeSchemaInvalid,
					Field:   fmt.Sprintf("actors.%s.auth.max_refreshes", id),
					Message: fmt.Sprintf("must be between 1 and %d", MaxAllowedRefreshes),
				})
			}
		} else if actor.Auth.RefreshTimeoutSeconds != 0 || actor.Auth.MaxRefreshes != 0 {
			errs = append(errs, ValidationError{
				Code:    ErrCodeSchemaInvalid,
				Field:   fmt.Sprintf("actors.%s.auth.refresh", id),
				Message: "refresh_timeout_seconds and max_refreshes require auth.refresh",
			})
		}

		switch actor.Auth.SessionMode {
		case "", "stateless", "cookie_jar":
		default:
			errs = append(errs, ValidationError{
				Code:    ErrCodeSchemaInvalid,
				Field:   fmt.Sprintf("actors.%s.auth.session_mode", id),
				Message: "must be 'stateless' or 'cookie_jar'",
			})
		}
		if actor.Auth.CSRF != nil {
			if actor.Auth.SessionMode == "stateless" {
				errs = append(errs, ValidationError{
					Code:    ErrCodeSchemaInvalid,
					Field:   fmt.Sprintf("actors.%s.auth.csrf", id),
					Message: "csrf requires session_mode 'cookie_jar'",
				})
			}
			if strings.TrimSpace(actor.Auth.CSRF.CookieName) == "" || strings.TrimSpace(actor.Auth.CSRF.HeaderName) == "" {
				errs = append(errs, ValidationError{
					Code:    ErrCodeSchemaInvalid,
					Field:   fmt.Sprintf("actors.%s.auth.csrf", id),
					Message: "cookie_name and header_name are required",
				})
			}
			if bp := strings.TrimSpace(actor.Auth.CSRF.BootstrapURL); bp != "" {
				if err := validateVerifyURL(bp); err != nil {
					errs = append(errs, ValidationError{
						Code:    ErrCodeSchemaInvalid,
						Field:   fmt.Sprintf("actors.%s.auth.csrf.bootstrap_url", id),
						Message: err.Error(),
					})
				}
			}
		}

		if actor.VerifyURL != "" {
			if err := validateVerifyURL(actor.VerifyURL); err != nil {
				errs = append(errs, ValidationError{
					Code:    ErrCodeSchemaInvalid,
					Field:   fmt.Sprintf("actors.%s.verify_url", id),
					Message: err.Error(),
				})
			}
		}
	}

	if len(c.Actors) >= 2 && len(tenants) < 2 && len(roles) < 2 {
		errs = append(errs, ValidationError{
			Code:    ErrCodeSchemaInvalid,
			Field:   "actors",
			Message: "actors must include at least two distinct tenants (BOLA) or two distinct roles (BFLA)",
		})
	}
	return errs
}

func (c *Config) validateTenantContext() ValidationErrors {
	var errs ValidationErrors
	slotNames := make([]string, 0, len(c.TenantContext.Values))
	for slotName := range c.TenantContext.Values {
		slotNames = append(slotNames, slotName)
	}
	sort.Strings(slotNames)

	for _, slotName := range slotNames {
		if strings.TrimSpace(slotName) == "" {
			errs = append(errs, ValidationError{
				Code:    ErrCodeSchemaInvalid,
				Field:   "tenant_context.values",
				Message: "slot name cannot be empty",
			})
			continue
		}
		actorMap := c.TenantContext.Values[slotName]
		if len(actorMap) == 0 {
			errs = append(errs, ValidationError{
				Code:    ErrCodeSchemaInvalid,
				Field:   fmt.Sprintf("tenant_context.values.%s", slotName),
				Message: "slot must define at least one actor mapping",
			})
			continue
		}

		actorIDs := make([]string, 0, len(actorMap))
		for actorID := range actorMap {
			actorIDs = append(actorIDs, actorID)
		}
		sort.Strings(actorIDs)

		for _, actorID := range actorIDs {
			field := fmt.Sprintf("tenant_context.values.%s.%s", slotName, actorID)
			if _, ok := c.Actors[actorID]; !ok {
				errs = append(errs, ValidationError{
					Code:    ErrCodeSchemaInvalid,
					Field:   field,
					Message: "references unknown actor",
				})
			}
			if strings.TrimSpace(actorMap[actorID]) == "" {
				errs = append(errs, ValidationError{
					Code:    ErrCodeSchemaInvalid,
					Field:   field,
					Message: "tenant context value cannot be empty",
				})
			}
		}
	}
	return errs
}

func (c *Config) validateCanaries() ValidationErrors {
	var errs ValidationErrors
	actorIDs := make([]string, 0, len(c.Canaries))
	for id := range c.Canaries {
		actorIDs = append(actorIDs, id)
	}
	sort.Strings(actorIDs)

	for _, actorID := range actorIDs {
		if _, ok := c.Actors[actorID]; !ok {
			errs = append(errs, ValidationError{
				Code:    ErrCodeSchemaInvalid,
				Field:   fmt.Sprintf("canaries.%s", actorID),
				Message: "references unknown actor",
			})
		}
		for idx, canary := range c.Canaries[actorID] {
			if len(canary.Value) < MinCanaryLength {
				errs = append(errs, ValidationError{
					Code:    ErrCodeSchemaInvalid,
					Field:   fmt.Sprintf("canaries.%s[%d].value", actorID, idx),
					Message: fmt.Sprintf("canary value must be at least %d characters", MinCanaryLength),
				})
			}
			if canary.Scope != "private" && canary.Scope != "admin" {
				errs = append(errs, ValidationError{
					Code:    ErrCodeSchemaInvalid,
					Field:   fmt.Sprintf("canaries.%s[%d].scope", actorID, idx),
					Message: "scope must be 'private' or 'admin'",
				})
			}
		}
	}
	return errs
}

func (c *Config) validatePolicy() ValidationErrors {
	var errs ValidationErrors
	ratio := c.EffectiveMaxInconclusiveRatio()
	if ratio < 0.0 || ratio > 1.0 {
		errs = append(errs, ValidationError{
			Code:    ErrCodeSchemaInvalid,
			Field:   "policy.max_inconclusive_ratio",
			Message: "must be between 0.0 and 1.0",
		})
	}
	for i, ep := range c.Policy.SharedEndpoints {
		if strings.TrimSpace(ep) == "" {
			errs = append(errs, ValidationError{
				Code:    ErrCodeSchemaInvalid,
				Field:   fmt.Sprintf("policy.shared_endpoints[%d]", i),
				Message: "entry cannot be empty",
			})
		}
	}
	for i, ep := range c.Policy.AdminOnly {
		if strings.TrimSpace(ep) == "" {
			errs = append(errs, ValidationError{
				Code:    ErrCodeSchemaInvalid,
				Field:   fmt.Sprintf("policy.admin_only[%d]", i),
				Message: "entry cannot be empty",
			})
		}
	}
	return errs
}

func (c *Config) validateMutations() ValidationErrors {
	var errs ValidationErrors
	for i, fk := range c.Mutations.FKFields {
		if strings.TrimSpace(fk) == "" {
			errs = append(errs, ValidationError{
				Code:    ErrCodeSchemaInvalid,
				Field:   fmt.Sprintf("mutations.fk_fields[%d]", i),
				Message: "FK field name cannot be empty",
			})
		}
	}
	return errs
}

// ValidateRuntime checks Gate 2/3 runtime preconditions (Trace_B presence, verify_url,
// mutation safety guards, and auth environment variables).
func (c *Config) ValidateRuntime(opts RuntimeOptions) error {
	var errs ValidationErrors

	effectiveBaseURL := c.Target.BaseURL
	if opts.BaseURLOverride != "" {
		if err := validateHTTPURL(opts.BaseURLOverride, true); err != nil {
			errs = append(errs, ValidationError{
				Code:    ErrCodeSchemaInvalid,
				Field:   "base_url_override",
				Message: err.Error(),
			})
		} else {
			effectiveBaseURL = opts.BaseURLOverride
		}
	}

	if opts.SourceActor != "" {
		if _, ok := c.Actors[opts.SourceActor]; !ok {
			errs = append(errs, ValidationError{
				Code:    ErrCodeSchemaInvalid,
				Field:   "source_actor",
				Message: fmt.Sprintf("actor %q is not defined in actors", opts.SourceActor),
			})
		}
	}

	// Gate 2 Correction #1: at least one oracle anchor (declared canaries OR Trace_B).
	if !opts.HasTraceB && c.TotalDeclaredCanaries() == 0 {
		errs = append(errs, ValidationError{
			Code:    ErrCodeInsufficientOracleInput,
			Field:   "canaries",
			Message: "declare at least 1 canary value in canaries or provide Trace_B (--trace-b)",
		})
	}

	// Gate 3 Decision #3: verify_url is mandatory for every actor when Trace_B is absent.
	if !opts.HasTraceB && !opts.AllowUnverifiedAuth {
		actorIDs := make([]string, 0, len(c.Actors))
		for id := range c.Actors {
			actorIDs = append(actorIDs, id)
		}
		sort.Strings(actorIDs)
		for _, id := range actorIDs {
			if strings.TrimSpace(c.Actors[id].VerifyURL) == "" {
				errs = append(errs, ValidationError{
					Code:    ErrCodeMissingVerifyURL,
					Field:   fmt.Sprintf("actors.%s.verify_url", id),
					Message: "verify_url is mandatory when Trace_B is absent (or pass --allow-unverified-auth)",
				})
			}
		}
	}

	// Mutations safety guard: require Trace_B AND (loopback OR ephemeral: true).
	if opts.AllowMutations {
		if !opts.HasTraceB {
			errs = append(errs, ValidationError{
				Code:    ErrCodeMutationsRequireTraceB,
				Field:   "allow_mutations",
				Message: "--allow-mutations requires Trace_B for the Self-Mutation Control Probe on R_B",
			})
		}
		if !IsLoopbackURL(effectiveBaseURL) && !c.Target.Ephemeral {
			errs = append(errs, ValidationError{
				Code:    ErrCodeMutationsUnsafeTarget,
				Field:   "target.ephemeral",
				Message: "--allow-mutations on non-loopback target requires target.ephemeral: true",
			})
		}
	}

	if opts.EnvLookup != nil {
		actorIDs := make([]string, 0, len(c.Actors))
		for id := range c.Actors {
			actorIDs = append(actorIDs, id)
		}
		sort.Strings(actorIDs)
		for _, id := range actorIDs {
			actor := c.Actors[id]
			hNames := make([]string, 0, len(actor.Auth.Env))
			for h := range actor.Auth.Env {
				hNames = append(hNames, h)
			}
			sort.Strings(hNames)
			for _, h := range hNames {
				envVar := actor.Auth.Env[h].Var
				val, ok := opts.EnvLookup(envVar)
				if !ok || strings.TrimSpace(val) == "" {
					errs = append(errs, ValidationError{
						Code:    ErrCodeMissingAuthEnv,
						Field:   fmt.Sprintf("actors.%s.auth.env.%s.var", id, h),
						Message: fmt.Sprintf("environment variable %q is missing or empty", envVar),
					})
				}
			}
		}
	}

	if len(errs) > 0 {
		return errs
	}
	return nil
}

// IsLoopbackURL reports whether rawURL targets localhost, 127.0.0.1, or ::1.
func IsLoopbackURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return false
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func validateHTTPURL(raw string, requireHost bool) error {
	if strings.TrimSpace(raw) == "" {
		return errors.New("URL is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("URL scheme must be http or https, got %q", u.Scheme)
	}
	if u.User != nil {
		return errors.New("URL must not contain userinfo credentials")
	}
	if requireHost && u.Hostname() == "" {
		return errors.New("URL host is required")
	}
	return nil
}

func validateVerifyURL(raw string) error {
	if strings.HasPrefix(raw, "/") {
		if strings.HasPrefix(raw, "//") {
			return errors.New("verify_url must be a relative path starting with single '/' or full http/https URL")
		}
		_, err := url.ParseRequestURI(raw)
		return err
	}
	return validateHTTPURL(raw, true)
}

func isPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}
