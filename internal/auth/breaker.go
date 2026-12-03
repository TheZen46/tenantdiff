// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"context"
	"fmt"
	"net/http"
	"sync"
)

// VerifyActorFunc checks live session health for actorID when consecutive auth errors cross threshold.
type VerifyActorFunc func(ctx context.Context, actorID string) error

// CircuitBreaker tracks per-actor consecutive 401/login-wall signals and aborts the run if a session expires mid-flight.
type CircuitBreaker struct {
	threshold             int
	verifyFn              VerifyActorFunc
	mu                    sync.Mutex
	consecutive           map[string]int
	verifying             map[string]bool
	tripped               bool
	tripActor, tripReason string
	tripErr               error
}

// NewCircuitBreaker constructs a thread-safe Auth Circuit Breaker defaulting to 3 consecutive failures.
func NewCircuitBreaker(threshold int, verifyFn VerifyActorFunc) *CircuitBreaker {
	if threshold <= 0 {
		threshold = 3
	}
	return &CircuitBreaker{threshold: threshold, verifyFn: verifyFn, consecutive: make(map[string]int), verifying: make(map[string]bool)}
}

// RecordResponse inspects an HTTP response and updates actor session health state.
func (cb *CircuitBreaker) RecordResponse(ctx context.Context, actorID string, resp *http.Response, bodySnippet []byte) error {
	if resp == nil {
		return cb.Err()
	}
	return cb.RecordOutcome(ctx, actorID, resp.StatusCode, resp.Header.Get("Location"), resp.Header.Get("Content-Type"), bodySnippet)
}

// RecordOutcome records an HTTP outcome and returns *AuthError(AUTH_BROKEN) if session liveness failed mid-run.
func (cb *CircuitBreaker) RecordOutcome(ctx context.Context, actorID string, status int, location, contentType string, bodySnippet []byte) error {
	if actorID == "" || actorID == "anonymous" {
		return cb.Err()
	}
	authFail, reason := classifyAuthFailure(status, location, contentType, bodySnippet)
	cb.mu.Lock()
	if cb.tripped || !authFail {
		if !cb.tripped {
			cb.consecutive[actorID] = 0
		}
		err := cb.tripErr
		cb.mu.Unlock()
		return err
	}
	cb.consecutive[actorID]++
	if cb.consecutive[actorID] < cb.threshold || cb.verifying[actorID] {
		cb.mu.Unlock()
		return nil
	}
	if cb.verifyFn == nil {
		cb.tripped, cb.tripActor, cb.tripReason = true, actorID, reason
		cb.tripErr = &AuthError{ErrCodeAuthBroken, actorID, reason}
		err := cb.tripErr
		cb.mu.Unlock()
		return err
	}
	cb.verifying[actorID] = true
	cb.mu.Unlock()
	verifyErr := cb.verifyFn(ctx, actorID)
	cb.mu.Lock()
	delete(cb.verifying, actorID)
	if !cb.tripped {
		if verifyErr == nil {
			cb.consecutive[actorID] = 0
		} else {
			r := fmt.Sprintf("%s; healthcheck failed: %v", reason, verifyErr)
			cb.tripped, cb.tripActor, cb.tripReason = true, actorID, r
			cb.tripErr = &AuthError{ErrCodeAuthBroken, actorID, r}
		}
	}
	err := cb.tripErr
	cb.mu.Unlock()
	return err
}

// Trip immediately moves the breaker into AUTH_BROKEN for actorID.
func (cb *CircuitBreaker) Trip(actorID, reason string) error {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if !cb.tripped {
		cb.tripped, cb.tripActor, cb.tripReason = true, actorID, reason
		cb.tripErr = &AuthError{ErrCodeAuthBroken, actorID, reason}
	}
	return cb.tripErr
}

// Tripped reports whether the breaker has tripped and which actor caused the abort.
func (cb *CircuitBreaker) Tripped() (actorID, reason string, ok bool) {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	return cb.tripActor, cb.tripReason, cb.tripped
}

// Err returns the AUTH_BROKEN error if the breaker has tripped, or nil.
func (cb *CircuitBreaker) Err() error {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	return cb.tripErr
}

// IsAuthFailureResponse reports whether an HTTP response indicates expired or missing authentication.
func IsAuthFailureResponse(status int, location, contentType string, bodySnippet []byte) bool {
	fail, _ := classifyAuthFailure(status, location, contentType, bodySnippet)
	return fail
}

func classifyAuthFailure(status int, location, contentType string, bodySnippet []byte) (bool, string) {
	switch {
	case status == http.StatusUnauthorized:
		return true, "received HTTP 401 Unauthorized"
	case IsLoginRedirect(status, location):
		return true, fmt.Sprintf("received login redirect (%d -> %s)", status, location)
	case status >= 200 && status <= 299 && IsHTMLLoginWall(contentType, bodySnippet):
		return true, "received HTML login wall instead of API payload"
	default:
		return false, ""
	}
}
