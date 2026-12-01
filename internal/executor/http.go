// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package executor

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/TheZen46/tenantdiff/internal/align"
	"github.com/TheZen46/tenantdiff/internal/auth"
	"github.com/TheZen46/tenantdiff/internal/config"
	"github.com/TheZen46/tenantdiff/internal/oracle"
	"github.com/TheZen46/tenantdiff/internal/trace"
)

const maxProbeBodyBytes = 1024 * 1024

var (
	reNegUUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reNegULID = regexp.MustCompile(`(?i)^[0-7][0-9A-HJKMNP-TV-Z]{25}$`)
	reNegInt  = regexp.MustCompile(`^[0-9]+$`)
	reNegHex  = regexp.MustCompile(`^[0-9a-fA-F]{8,}$`)
)

func executeProbe(ctx context.Context, client *http.Client, cfg *config.Config, creds *auth.Credentials, actorID, baseOverride string, vec align.ProbeVector) oracle.ProbeSnapshot {
	return executeHTTPProbe(ctx, client, cfg, creds, actorID, baseOverride, vec, nil, "", nil)
}

func executeHTTPProbe(ctx context.Context, client *http.Client, cfg *config.Config, creds *auth.Credentials, actorID, baseOverride string, vec align.ProbeVector, body []byte, contentType string, extraHeaders map[string]string) oracle.ProbeSnapshot {
	targetURL, hostHeader, err := buildTargetURL(cfg, actorID, baseOverride, vec.Host, vec.EscapedPath, vec.RawQuery)
	if err != nil {
		return oracle.ProbeSnapshot{TransportError: err.Error()}
	}
	method := vec.Method
	if method == "" {
		method = http.MethodGet
	}
	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL.String(), bodyReader)
	if err != nil {
		return oracle.ProbeSnapshot{TransportError: err.Error()}
	}

	if actorID != "anonymous" && creds != nil {
		creds.Apply(req)
	}
	for k, v := range vec.Headers {
		if !strings.EqualFold(k, "Host") {
			req.Header.Set(k, v)
		}
	}
	for k, v := range extraHeaders {
		if !strings.EqualFold(k, "Host") {
			req.Header.Set(k, v)
		}
	}
	if len(body) > 0 {
		ct := contentType
		if ct == "" {
			ct = "application/json"
		}
		req.Header.Set("Content-Type", ct)
	}
	if strings.TrimSpace(vec.Host) != "" {
		req.Host = hostHeader
	}

	resp, err := client.Do(req)
	if err != nil {
		return oracle.ProbeSnapshot{TransportError: err.Error()}
	}
	defer resp.Body.Close()

	respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxProbeBodyBytes))
	if readErr != nil {
		return oracle.ProbeSnapshot{StatusCode: resp.StatusCode, TransportError: readErr.Error()}
	}

	ct := resp.Header.Get("Content-Type")
	snap := oracle.ProbeSnapshot{
		StatusCode:  resp.StatusCode,
		Location:    resp.Header.Get("Location"),
		ContentType: ct,
		ETag:        resp.Header.Get("ETag"),
		RawBody:     respBody,
	}
	if (ct == "" || trace.IsJSONContentType(ct)) && len(respBody) > 0 {
		if leaves, flatErr := trace.FlattenJSON(respBody); flatErr == nil {
			snap.Leaves = leaves
			snap.ItemCount, snap.HasCollection = oracle.ComputeCardinality(respBody)
		}
	}
	return snap
}

func buildTargetURL(cfg *config.Config, actorID, baseOverride, vecHost, escapedPath, rawQuery string) (*url.URL, string, error) {
	dialBase := strings.TrimSpace(baseOverride)
	if dialBase == "" && cfg != nil {
		if actorID != "" && actorID != "anonymous" && cfg.Actors[actorID].BaseURL != "" {
			dialBase = cfg.Actors[actorID].BaseURL
		} else {
			dialBase = cfg.Target.BaseURL
		}
	}
	u, err := url.Parse(dialBase)
	if err != nil {
		return nil, "", err
	}

	joinedEscaped := joinEscapedPaths(u.EscapedPath(), escapedPath)
	decodedPath, err := url.PathUnescape(joinedEscaped)
	if err != nil {
		decodedPath = joinedEscaped
	}
	u.Path = decodedPath
	u.RawPath = joinedEscaped
	u.RawQuery = rawQuery
	u.ForceQuery = false

	hostHeader := strings.TrimSpace(vecHost)
	if hostHeader == "" {
		hostHeader = u.Host
	}
	return u, hostHeader, nil
}

func joinEscapedPaths(baseEscaped, probeEscaped string) string {
	b := strings.TrimRight(baseEscaped, "/")
	if probeEscaped == "" {
		if b == "" {
			return "/"
		}
		return b
	}
	if !strings.HasPrefix(probeEscaped, "/") {
		probeEscaped = "/" + probeEscaped
	}
	if b == "" || b == "/" {
		return probeEscaped
	}
	return b + probeEscaped
}

func buildNegativePath(escapedPath string) (string, bool) {
	segs := strings.Split(escapedPath, "/")
	for i := len(segs) - 1; i >= 1; i-- {
		seg := segs[i]
		if seg == "" {
			continue
		}
		switch {
		case reNegUUID.MatchString(seg):
			segs[i] = "00000000-0000-4000-8000-000000000000"
			return strings.Join(segs, "/"), true
		case reNegULID.MatchString(seg):
			segs[i] = "00000000000000000000000000"
			return strings.Join(segs, "/"), true
		case reNegInt.MatchString(seg):
			segs[i] = "999999999"
			return strings.Join(segs, "/"), true
		case reNegHex.MatchString(seg):
			segs[i] = "ffffffffffffffff"
			return strings.Join(segs, "/"), true
		}
	}
	return "", false
}

func inferVerifyURLs(traceA, traceB []trace.Record) map[string]string {
	out := make(map[string]string)
	for _, list := range [][]trace.Record{traceA, traceB} {
		for _, rec := range list {
			if rec.Actor == "" || rec.Actor == "anonymous" || rec.Method != http.MethodGet {
				continue
			}
			if _, exists := out[rec.Actor]; exists {
				continue
			}
			target := rec.URL.EscapedPath
			if rec.URL.RawQuery != "" {
				target += "?" + rec.URL.RawQuery
			}
			out[rec.Actor] = target
		}
	}
	return out
}

func collectVerifyPaths(cfg *config.Config, inferred map[string]string) map[string]string {
	out := make(map[string]string)
	if cfg == nil {
		return out
	}
	for id, a := range cfg.Actors {
		if vp := strings.TrimSpace(a.VerifyURL); vp != "" {
			out[id] = vp
		} else if vp := strings.TrimSpace(inferred[id]); vp != "" {
			out[id] = vp
		}
	}
	return out
}

func extractActorHeaders(cfg *config.Config, actorID string) (string, map[string]string) {
	if cfg == nil {
		return "", nil
	}
	actor, ok := cfg.Actors[actorID]
	if !ok {
		return "", nil
	}
	var host string
	headers := make(map[string]string)
	for k, v := range actor.Context {
		if strings.EqualFold(k, "Host") {
			host = v
		} else {
			headers[k] = v
		}
	}
	if len(headers) == 0 {
		headers = nil
	}
	return host, headers
}
