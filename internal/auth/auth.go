// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/TheZen46/tenantdiff/internal/config"
)

const (
	acquireSchemaVersion = "1.0"
	maxAcquireStdout     = 64 * 1024
	maxAcquireStderr     = 4 * 1024
	maxPreflightBody     = 256 * 1024

	ErrCodeAcquireTimeout       = "ACQUIRE_TIMEOUT"
	ErrCodeAcquireFailed        = "ACQUIRE_FAILED"
	ErrCodeAcquireInvalidOutput = "ACQUIRE_INVALID_OUTPUT"
	ErrCodeAcquireEmptyCreds    = "ACQUIRE_EMPTY_CREDENTIALS"
	ErrCodeMissingAuthEnv       = config.ErrCodeMissingAuthEnv
	ErrCodeMissingVerifyURL     = config.ErrCodeMissingVerifyURL
	ErrCodePreflightAuthFailed  = "PREFLIGHT_AUTH_FAILED"
	ErrCodeDuplicateIdentity    = "PREFLIGHT_DUPLICATE_IDENTITY"
	ErrCodeAuthBroken           = "AUTH_BROKEN"
)

// AuthError is a deterministic, secret-free error returned by credential, pre-flight, and breaker operations.
type AuthError struct{ Code, Actor, Message string }

func (e *AuthError) Error() string {
	if e.Actor == "" {
		return fmt.Sprintf("[%s] %s", e.Code, e.Message)
	}
	return fmt.Sprintf("[%s] actor=%s: %s", e.Code, e.Actor, e.Message)
}

// HasCode reports whether err wraps an AuthError with the given code.
func HasCode(err error, code string) bool {
	var ae *AuthError
	return errors.As(err, &ae) && ae.Code == code
}

// Credentials holds resolved RAM-only headers, static Cookie header, and optional Host override.
type Credentials struct {
	ActorID, HostOverride, HealthcheckPath string
	Headers                                map[string]string
}

// String returns secret-free metadata so logging Credentials never leaks tokens or cookies.
func (c *Credentials) String() string {
	if c == nil {
		return "Credentials<nil>"
	}
	return fmt.Sprintf("Credentials{actor=%s headers=%v host_override=%q}", c.ActorID, slices.Sorted(maps.Keys(c.Headers)), c.HostOverride)
}

// Apply injects RAM credentials and static Host override onto req without touching any CookieJar.
func (c *Credentials) Apply(req *http.Request) {
	if c == nil || req == nil {
		return
	}
	for k, v := range c.Headers {
		if strings.EqualFold(k, "Host") {
			req.Host = v
		} else {
			req.Header.Set(k, v)
		}
	}
	if c.HostOverride != "" {
		req.Host = c.HostOverride
	}
}

// Fingerprint returns a SHA-256 hex digest of resolved headers and host override without exposing secrets.
func (c *Credentials) Fingerprint() string {
	if c == nil {
		return ""
	}
	items := make([]string, 0, len(c.Headers))
	for k, v := range c.Headers {
		items = append(items, strings.ToLower(strings.TrimSpace(k))+"="+v)
	}
	slices.Sort(items)
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(c.HostOverride)) + "\x00" + strings.Join(items, "\x00")))
	return hex.EncodeToString(sum[:])
}

// ResolveOptions controls env lookup and target metadata passed to pre-run acquire hooks.
type ResolveOptions struct {
	TargetBaseURL string
	EnvLookup     func(string) (string, bool)
	BaseEnv       []string
}

type acquireInput struct {
	SchemaVersion string `json:"schema_version"`
	Op            string `json:"op"`
	ActorSlot     string `json:"actor_slot"`
	Target        string `json:"target"`
	VirtualHost   string `json:"virtual_host,omitempty"`
}

type acquireCookie struct{ Name, Value string }

type acquireOutput struct {
	SchemaVersion   string            `json:"schema_version"`
	Headers         map[string]string `json:"headers"`
	Cookies         []acquireCookie   `json:"cookies"`
	HostOverride    string            `json:"host_override"`
	HealthcheckPath string            `json:"healthcheck_path"`
}

// ResolveAll resolves static env credentials or executes 1-shot pre-run acquire hooks in RAM.
func ResolveAll(ctx context.Context, cfg *config.Config, opts ResolveOptions) (map[string]*Credentials, error) {
	if cfg == nil {
		return nil, &AuthError{Code: config.ErrCodeSchemaInvalid, Message: "config is required"}
	}
	lookup, targetURL := opts.EnvLookup, strings.TrimSpace(opts.TargetBaseURL)
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if targetURL == "" {
		targetURL = cfg.Target.BaseURL
	}
	out := make(map[string]*Credentials, len(cfg.Actors))
	for _, id := range slices.Sorted(maps.Keys(cfg.Actors)) {
		actor := cfg.Actors[id]
		if len(actor.Auth.Env) > 0 {
			headers := make(map[string]string, len(actor.Auth.Env))
			for hName, spec := range actor.Auth.Env {
				val, ok := lookup(spec.Var)
				if !ok || val == "" {
					return nil, &AuthError{ErrCodeMissingAuthEnv, id, fmt.Sprintf("missing or empty env var %q for %q", spec.Var, hName)}
				}
				headers[hName] = spec.Prefix + val
			}
			out[id] = &Credentials{ActorID: id, Headers: headers, HostOverride: hostFromActor(actor)}
		} else if len(actor.Auth.Acquire) > 0 {
			targetForActor := targetURL
			if actor.BaseURL != "" {
				targetForActor = actor.BaseURL
			}
			creds, err := resolveAcquireActor(ctx, id, actor, targetForActor, opts.BaseEnv)
			if err != nil {
				return nil, err
			}
			out[id] = creds
		}
	}
	return out, nil
}

func resolveAcquireActor(ctx context.Context, actorID string, actor config.ActorConfig, targetURL string, baseEnv []string) (*Credentials, error) {
	return execCredentialHook(ctx, "acquire", actor.Auth.Acquire, actor.Auth.AcquireTimeoutSeconds, actorID, targetURL, hostFromActor(actor), baseEnv)
}

func execCredentialHook(ctx context.Context, op string, argv []string, timeoutSec int, actorID, targetURL, hostOverride string, baseEnv []string) (*Credentials, error) {
	if len(argv) == 0 {
		return nil, &AuthError{ErrCodeAcquireFailed, actorID, op + " command is not configured"}
	}
	if timeoutSec <= 0 {
		timeoutSec = config.DefaultAcquireTimeoutSec
	}
	runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()
	env := append([]string(nil), baseEnv...)
	if len(env) == 0 {
		env = os.Environ()
	}
	stdinBytes, err := json.Marshal(acquireInput{acquireSchemaVersion, op, actorID, targetURL, hostOverride})
	if err != nil {
		return nil, &AuthError{ErrCodeAcquireFailed, actorID, err.Error()}
	}
	cmd := exec.CommandContext(runCtx, argv[0], argv[1:]...)
	cmd.Env, cmd.Stdin = append(env, "TENANTDIFF_ACTOR_SLOT="+actorID, "TENANTDIFF_TARGET="+targetURL), bytes.NewReader(append(stdinBytes, '\n'))
	stdoutBuf, stderrBuf := &cappedBuffer{max: maxAcquireStdout + 1}, &cappedBuffer{max: maxAcquireStderr}
	cmd.Stdout, cmd.Stderr = stdoutBuf, stderrBuf
	if runErr := cmd.Run(); errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		return nil, &AuthError{ErrCodeAcquireTimeout, actorID, fmt.Sprintf("%s timed out after %ds", op, timeoutSec)}
	} else if runErr != nil {
		msg := strings.TrimSpace(stderrBuf.buf.String())
		if msg == "" {
			msg = runErr.Error()
		}
		return nil, &AuthError{ErrCodeAcquireFailed, actorID, msg}
	}
	if stdoutBuf.buf.Len() > maxAcquireStdout {
		return nil, &AuthError{ErrCodeAcquireInvalidOutput, actorID, fmt.Sprintf("%s stdout exceeded %d bytes", op, maxAcquireStdout)}
	}
	var out acquireOutput
	dec := json.NewDecoder(bytes.NewReader(stdoutBuf.buf.Bytes()))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil || out.SchemaVersion != acquireSchemaVersion {
		return nil, &AuthError{ErrCodeAcquireInvalidOutput, actorID, fmt.Sprintf("invalid %s JSON or schema_version %q", op, out.SchemaVersion)}
	}
	headers := make(map[string]string, len(out.Headers)+1)
	for k, v := range out.Headers {
		if strings.TrimSpace(k) != "" && v != "" {
			headers[k] = v
		}
	}
	var cookies []string
	for _, c := range out.Cookies {
		if name := strings.TrimSpace(c.Name); name != "" {
			cookies = append(cookies, name+"="+c.Value)
		}
	}
	if len(cookies) > 0 {
		headers["Cookie"] = strings.Join(cookies, "; ")
	}
	if len(headers) == 0 {
		return nil, &AuthError{ErrCodeAcquireEmptyCreds, actorID, op + " output returned neither headers nor cookies"}
	}
	host := strings.TrimSpace(out.HostOverride)
	if host == "" {
		host = hostOverride
	}
	return &Credentials{actorID, host, strings.TrimSpace(out.HealthcheckPath), headers}, nil
}

// NewStaticHTTPClient constructs a stateless HTTP client (Jar == nil, zero automatic redirects).
func NewStaticHTTPClient(timeout time.Duration, insecureTLS bool) *http.Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	tr := &http.Transport{}
	if insecureTLS {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	return &http.Client{Timeout: timeout, Transport: tr, Jar: nil, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// PreflightOptions configures Pre-Flight liveness and identity distinctness verification.
type PreflightOptions struct {
	Config                         *config.Config
	Credentials                    map[string]*Credentials
	SessionManager                 *SessionManager
	Client                         *http.Client
	SourceActor, BaseURLOverride   string
	ProbeActors                    []string
	HasTraceB, AllowUnverifiedAuth bool
	InferredVerifyURLs             map[string]string
}

// PreflightReport summarizes verified actor session healthcheck paths, response hashes, and extracted identity IDs.
type PreflightReport struct {
	VerifiedActors map[string]string
	ResponseHashes map[string]string
	IdentityIDs    map[string]string
}

// RunPreflight enforces verify_url requirements, credential distinctness, live auth health, and Identity(A) != Identity(B).
func RunPreflight(ctx context.Context, opts PreflightOptions) (*PreflightReport, error) {
	if opts.Config == nil {
		return nil, &AuthError{Code: config.ErrCodeSchemaInvalid, Message: "config is required"}
	}
	client := opts.Client
	if client == nil {
		client = NewStaticHTTPClient(10*time.Second, false)
	}
	seen, actors := make(map[string]struct{}), make([]string, 0, len(opts.Config.Actors))
	addActor := func(id string) {
		if _, ok := seen[id]; id != "" && !ok {
			seen[id], actors = struct{}{}, append(actors, id)
		}
	}
	addActor(opts.SourceActor)
	for _, id := range opts.ProbeActors {
		addActor(id)
	}
	if len(opts.ProbeActors) == 0 {
		for _, id := range slices.Sorted(maps.Keys(opts.Config.Actors)) {
			addActor(id)
		}
	}
	srcCreds := opts.Credentials[opts.SourceActor]
	rep := &PreflightReport{
		VerifiedActors: make(map[string]string, len(actors)),
		ResponseHashes: make(map[string]string, len(actors)),
		IdentityIDs:    make(map[string]string, len(actors)),
	}
	for _, id := range actors {
		if id == "anonymous" {
			continue
		}
		if opts.Credentials[id] == nil && opts.SessionManager == nil {
			return nil, &AuthError{ErrCodePreflightAuthFailed, id, "missing resolved credentials"}
		}
		if id != opts.SourceActor && srcCreds != nil && opts.Credentials[id] != nil && srcCreds.Fingerprint() == opts.Credentials[id].Fingerprint() {
			return nil, &AuthError{ErrCodeDuplicateIdentity, id, fmt.Sprintf("credentials match source actor %q", opts.SourceActor)}
		}
		vp := strings.TrimSpace(opts.Config.Actors[id].VerifyURL)
		if !opts.HasTraceB && !opts.AllowUnverifiedAuth && vp == "" {
			return nil, &AuthError{ErrCodeMissingVerifyURL, id, "verify_url is required when Trace_B is absent"}
		}
		if vp == "" && opts.HasTraceB {
			vp = strings.TrimSpace(opts.InferredVerifyURLs[id])
		}
		if vp == "" {
			continue
		}
		hash, identityID, err := probeVerifyURL(ctx, client, opts.Config, id, opts.BaseURLOverride, vp, opts.Credentials[id], opts.SessionManager)
		if err != nil {
			return nil, err
		}
		rep.VerifiedActors[id], rep.ResponseHashes[id] = vp, hash
		if identityID != "" {
			rep.IdentityIDs[id] = identityID
		}
	}
	if srcHash := rep.ResponseHashes[opts.SourceActor]; srcHash != "" {
		srcPath := rep.VerifiedActors[opts.SourceActor]
		for _, id := range actors {
			if id != "anonymous" && id != opts.SourceActor && rep.VerifiedActors[id] == srcPath && rep.ResponseHashes[id] == srcHash {
				return nil, &AuthError{ErrCodeDuplicateIdentity, id, fmt.Sprintf("verify_url %q returned identical payload to %q", srcPath, opts.SourceActor)}
			}
		}
	}
	return rep, nil
}

func probeVerifyURL(ctx context.Context, client *http.Client, cfg *config.Config, actorID, baseOverride, verifyPath string, creds *Credentials, sm *SessionManager) (string, string, error) {
	fail := func(msg string) (string, string, error) {
		return "", "", &AuthError{ErrCodePreflightAuthFailed, actorID, msg}
	}
	baseURL := strings.TrimSpace(baseOverride)
	if baseURL == "" {
		if baseURL = cfg.Actors[actorID].BaseURL; baseURL == "" {
			baseURL = cfg.Target.BaseURL
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(baseURL, "/")+"/"+strings.TrimLeft(verifyPath, "/"), nil)
	if err != nil {
		return fail(err.Error())
	}
	if sm != nil {
		sm.Apply(actorID, req)
	} else {
		creds.Apply(req)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fail(err.Error())
	}
	defer resp.Body.Close()
	if sm != nil {
		sm.ObserveResponse(actorID, resp)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPreflightBody))
	if err != nil {
		return fail(err.Error())
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return fail(fmt.Sprintf("verify_url %q redirected (%d -> %q)", verifyPath, resp.StatusCode, resp.Header.Get("Location")))
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 || IsHTMLLoginWall(resp.Header.Get("Content-Type"), body) {
		return fail(fmt.Sprintf("verify_url %q failed status %d", verifyPath, resp.StatusCode))
	}
	if trimmed := bytes.TrimSpace(body); len(trimmed) > 0 {
		sum := sha256.Sum256(trimmed)
		return hex.EncodeToString(sum[:]), extractIdentityID(trimmed), nil
	}
	return "", "", nil
}

func extractIdentityID(body []byte) string {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var root map[string]any
	if err := dec.Decode(&root); err != nil || len(root) == 0 {
		return ""
	}
	for _, path := range [][]string{
		{"id"},
		{"data", "id"},
		{"user", "id"},
		{"user_id"},
		{"data", "user", "id"},
		{"data", "user_id"},
	} {
		if val := lookupScalarAt(root, path); val != "" {
			return val
		}
	}
	return ""
}

func lookupScalarAt(obj map[string]any, path []string) string {
	cur := any(obj)
	for i, seg := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		v, exists := m[seg]
		if !exists {
			return ""
		}
		if i == len(path)-1 {
			switch s := v.(type) {
			case string:
				return strings.TrimSpace(s)
			case json.Number:
				return strings.TrimSpace(s.String())
			default:
				return ""
			}
		}
		cur = v
	}
	return ""
}

// IsLoginRedirect reports whether status/Location indicates an HTTP redirect to an authentication page.
func IsLoginRedirect(status int, location string) bool {
	if status != 301 && status != 302 && status != 303 && status != 307 && status != 308 {
		return false
	}
	lower := strings.ToLower(strings.TrimSpace(location))
	if u, err := url.Parse(lower); err == nil {
		lower = u.Path
	}
	return slices.ContainsFunc([]string{"login", "signin", "sign-in", "oauth", "sso", "auth/"}, func(m string) bool {
		return strings.Contains(lower, m)
	})
}

// IsHTMLLoginWall reports whether an HTTP 2xx body is an HTML login form rather than API JSON.
func IsHTMLLoginWall(contentType string, body []byte) bool {
	low := strings.ToLower(string(body))
	return strings.Contains(strings.ToLower(contentType), "text/html") && strings.Contains(low, "<form") &&
		(strings.Contains(low, `type="password"`) || strings.Contains(low, `type='password'`) || strings.Contains(low, "login") || strings.Contains(low, "sign in"))
}

func hostFromActor(actor config.ActorConfig) string {
	for k, v := range actor.Context {
		if strings.EqualFold(k, "Host") {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

type cappedBuffer struct {
	max int
	buf bytes.Buffer
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if rem := c.max - c.buf.Len(); rem > 0 {
		c.buf.Write(p[:min(len(p), rem)])
	}
	return len(p), nil
}
