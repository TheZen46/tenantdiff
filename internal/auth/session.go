// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"context"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/TheZen46/tenantdiff/internal/config"
)

type actorSession struct {
	mu                sync.Mutex
	actorID           string
	epoch             uint64
	creds             *Credentials
	refreshing        bool
	refreshDone       chan struct{}
	refreshCount      int
	maxRefreshes      int
	failedEpoch       uint64
	hasFailedEpoch    bool
	lastRefreshErr    error
	refreshArgv       []string
	refreshTimeoutSec int
	targetURL         string
	hostOverride      string
	baseEnv           []string
	cookieJarMode     bool
	cookies           map[string]string
	csrfCfg           *config.CSRFConfig
	csrfToken         string
}

// SessionManager manages thread-safe per-actor credentials, single-flight epoch token refresh,
// and opt-in isolated cookie/CSRF jars without sharing cookies across actors.
type SessionManager struct {
	cfg      *config.Config
	sessions map[string]*actorSession
}

// NewSessionManager constructs a per-actor SessionManager from initial resolved credentials.
func NewSessionManager(cfg *config.Config, initial map[string]*Credentials, baseOverride string, baseEnv []string) *SessionManager {
	sessions := make(map[string]*actorSession, len(initial))
	defaultBase := strings.TrimSpace(baseOverride)
	if defaultBase == "" && cfg != nil {
		defaultBase = strings.TrimSpace(cfg.Target.BaseURL)
	}
	seenIDs := make(map[string]struct{}, len(initial))
	addID := func(id string) {
		if id != "" && id != "anonymous" {
			seenIDs[id] = struct{}{}
		}
	}
	if cfg != nil {
		for id := range cfg.Actors {
			addID(id)
		}
	}
	for id := range initial {
		addID(id)
	}

	for id := range seenIDs {
		var actorCfg config.ActorConfig
		if cfg != nil {
			actorCfg = cfg.Actors[id]
		}
		targetURL := defaultBase
		if strings.TrimSpace(baseOverride) == "" && strings.TrimSpace(actorCfg.BaseURL) != "" {
			targetURL = strings.TrimSpace(actorCfg.BaseURL)
		}
		jarMode := strings.EqualFold(actorCfg.Auth.SessionMode, "cookie_jar") || actorCfg.Auth.CSRF != nil
		maxRef := actorCfg.Auth.MaxRefreshes
		if maxRef <= 0 {
			maxRef = config.DefaultMaxRefreshes
		}
		var clonedCreds *Credentials
		if c := initial[id]; c != nil {
			cp := *c
			cp.Headers = maps.Clone(c.Headers)
			clonedCreds = &cp
		}
		sess := &actorSession{
			actorID:           id,
			creds:             clonedCreds,
			maxRefreshes:      maxRef,
			refreshArgv:       append([]string(nil), actorCfg.Auth.Refresh...),
			refreshTimeoutSec: actorCfg.Auth.RefreshTimeoutSeconds,
			targetURL:         targetURL,
			hostOverride:      hostFromActor(actorCfg),
			baseEnv:           append([]string(nil), baseEnv...),
			cookieJarMode:     jarMode,
			cookies:           make(map[string]string),
			csrfCfg:           actorCfg.Auth.CSRF,
		}
		if clonedCreds != nil && sess.hostOverride == "" {
			sess.hostOverride = clonedCreds.HostOverride
		}
		if jarMode && clonedCreds != nil {
			seedCookiesFromHeaders(sess, clonedCreds.Headers)
		}
		sessions[id] = sess
	}
	return &SessionManager{cfg: cfg, sessions: sessions}
}

func seedCookiesFromHeaders(sess *actorSession, headers map[string]string) {
	for k, v := range headers {
		if !strings.EqualFold(k, "Cookie") {
			continue
		}
		for _, part := range strings.Split(v, ";") {
			part = strings.TrimSpace(part)
			eq := strings.IndexByte(part, '=')
			if eq <= 0 {
				continue
			}
			name := strings.TrimSpace(part[:eq])
			val := strings.TrimSpace(part[eq+1:])
			if name != "" {
				sess.cookies[name] = val
				if sess.csrfCfg != nil && strings.EqualFold(name, sess.csrfCfg.CookieName) {
					sess.csrfToken = val
				}
			}
		}
	}
}

// Bootstrap initializes CSRF cookies via any declared auth.csrf.bootstrap_url before pre-flight.
func (sm *SessionManager) Bootstrap(ctx context.Context, client *http.Client, baseOverride string) error {
	if sm == nil {
		return nil
	}
	if client == nil {
		client = NewStaticHTTPClient(0, false)
	}
	for _, id := range slices.Sorted(maps.Keys(sm.sessions)) {
		sess := sm.sessions[id]
		if sess.csrfCfg == nil || strings.TrimSpace(sess.csrfCfg.BootstrapURL) == "" {
			continue
		}
		baseURL := strings.TrimSpace(baseOverride)
		if baseURL == "" {
			baseURL = sess.targetURL
		}
		fullURL := strings.TrimRight(baseURL, "/") + "/" + strings.TrimLeft(strings.TrimSpace(sess.csrfCfg.BootstrapURL), "/")
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
		if err != nil {
			return &AuthError{ErrCodePreflightAuthFailed, id, fmt.Sprintf("csrf bootstrap request: %v", err)}
		}
		sm.Apply(id, req)
		resp, err := client.Do(req)
		if err != nil {
			return &AuthError{ErrCodePreflightAuthFailed, id, fmt.Sprintf("csrf bootstrap failed: %v", err)}
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
		resp.Body.Close()
		sm.ObserveResponse(id, resp)
		if resp.StatusCode < 200 || resp.StatusCode > 399 {
			return &AuthError{ErrCodePreflightAuthFailed, id, fmt.Sprintf("csrf bootstrap %q returned HTTP %d", sess.csrfCfg.BootstrapURL, resp.StatusCode)}
		}
	}
	return nil
}

// CanRefresh reports whether actorID has a mid-flight auth.refresh hook configured.
func (sm *SessionManager) CanRefresh(actorID string) bool {
	if sm == nil {
		return false
	}
	sess := sm.sessions[actorID]
	return sess != nil && len(sess.refreshArgv) > 0
}

// Epoch returns the current monotonic credential epoch for actorID.
func (sm *SessionManager) Epoch(actorID string) uint64 {
	if sm == nil {
		return 0
	}
	sess := sm.sessions[actorID]
	if sess == nil {
		return 0
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.epoch
}

// Apply injects actorID's current epoch headers, isolated Cookie jar, CSRF header, and Host override onto req.
func (sm *SessionManager) Apply(actorID string, req *http.Request) uint64 {
	if sm == nil || req == nil || actorID == "" || actorID == "anonymous" {
		return 0
	}
	sess := sm.sessions[actorID]
	if sess == nil {
		return 0
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()

	if sess.creds != nil {
		for k, v := range sess.creds.Headers {
			if strings.EqualFold(k, "Host") {
				req.Host = v
			} else if sess.cookieJarMode && strings.EqualFold(k, "Cookie") {
				continue
			} else {
				req.Header.Set(k, v)
			}
		}
		if sess.creds.HostOverride != "" {
			req.Host = sess.creds.HostOverride
		}
	}
	if sess.cookieJarMode && len(sess.cookies) > 0 {
		pairs := make([]string, 0, len(sess.cookies))
		for _, k := range slices.Sorted(maps.Keys(sess.cookies)) {
			pairs = append(pairs, k+"="+sess.cookies[k])
		}
		req.Header.Set("Cookie", strings.Join(pairs, "; "))
	}
	if sess.csrfCfg != nil && sess.csrfToken != "" {
		req.Header.Set(sess.csrfCfg.HeaderName, sess.csrfToken)
	}
	return sess.epoch
}

// ObserveResponse captures rotated Set-Cookie and CSRF cookie values strictly scoped to actorID.
func (sm *SessionManager) ObserveResponse(actorID string, resp *http.Response) {
	if sm == nil || resp == nil || actorID == "" || actorID == "anonymous" {
		return
	}
	sess := sm.sessions[actorID]
	if sess == nil || !sess.cookieJarMode {
		return
	}
	cookies := resp.Cookies()
	if len(cookies) == 0 {
		return
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	for _, c := range cookies {
		if c.Name == "" {
			continue
		}
		if c.MaxAge < 0 {
			delete(sess.cookies, c.Name)
			if sess.csrfCfg != nil && strings.EqualFold(c.Name, sess.csrfCfg.CookieName) {
				sess.csrfToken = ""
			}
			continue
		}
		sess.cookies[c.Name] = c.Value
		if sess.csrfCfg != nil && strings.EqualFold(c.Name, sess.csrfCfg.CookieName) {
			sess.csrfToken = c.Value
		}
	}
}

// RefreshIfNeeded executes auth.refresh under a single-flight mutex keyed by failedEpoch.
// Concurrent workers failing on the same epoch wait on one leader and reuse epoch+1 without re-running refresh.
func (sm *SessionManager) RefreshIfNeeded(ctx context.Context, actorID string, failedEpoch uint64) (uint64, bool, error) {
	if sm == nil {
		return 0, false, &AuthError{ErrCodeAuthBroken, actorID, "session manager unavailable"}
	}
	sess := sm.sessions[actorID]
	if sess == nil || len(sess.refreshArgv) == 0 {
		return 0, false, &AuthError{ErrCodeAuthBroken, actorID, "auth.refresh is not configured"}
	}

	sess.mu.Lock()
	for {
		if sess.epoch > failedEpoch {
			ep := sess.epoch
			sess.mu.Unlock()
			return ep, true, nil
		}
		if sess.hasFailedEpoch && sess.failedEpoch >= failedEpoch && sess.lastRefreshErr != nil {
			err := sess.lastRefreshErr
			ep := sess.epoch
			sess.mu.Unlock()
			return ep, false, err
		}
		if sess.refreshing {
			done := sess.refreshDone
			sess.mu.Unlock()
			select {
			case <-done:
			case <-ctx.Done():
				return failedEpoch, false, ctx.Err()
			}
			sess.mu.Lock()
			continue
		}
		if sess.refreshCount >= sess.maxRefreshes {
			err := &AuthError{ErrCodeAuthBroken, actorID, fmt.Sprintf("exceeded max_refreshes (%d)", sess.maxRefreshes)}
			sess.failedEpoch, sess.hasFailedEpoch, sess.lastRefreshErr = failedEpoch, true, err
			sess.mu.Unlock()
			return failedEpoch, false, err
		}

		sess.refreshing = true
		done := make(chan struct{})
		sess.refreshDone = done
		argv := append([]string(nil), sess.refreshArgv...)
		timeoutSec := sess.refreshTimeoutSec
		targetURL := sess.targetURL
		hostOverride := sess.hostOverride
		baseEnv := append([]string(nil), sess.baseEnv...)
		sess.mu.Unlock()

		newCreds, rErr := execCredentialHook(ctx, "refresh", argv, timeoutSec, actorID, targetURL, hostOverride, baseEnv)

		sess.mu.Lock()
		sess.refreshing = false
		if rErr != nil {
			wrapped := &AuthError{ErrCodeAuthBroken, actorID, fmt.Sprintf("refresh failed: %v", rErr)}
			sess.failedEpoch, sess.hasFailedEpoch, sess.lastRefreshErr = failedEpoch, true, wrapped
			close(done)
			sess.mu.Unlock()
			return sess.epoch, false, wrapped
		}
		sess.creds = newCreds
		if sess.cookieJarMode {
			sess.cookies = make(map[string]string)
			sess.csrfToken = ""
			seedCookiesFromHeaders(sess, newCreds.Headers)
		}
		sess.refreshCount++
		sess.epoch++
		sess.hasFailedEpoch = false
		sess.lastRefreshErr = nil
		ep := sess.epoch
		close(done)
		sess.mu.Unlock()
		return ep, true, nil
	}
}
