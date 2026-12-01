// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package trace

import (
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// ParseRawURL parses a relative or absolute URL while preserving EscapedPath, trailing slash,
// raw query ordering, '+' characters, and '?k' vs '?k=' distinctions (never using url.Values).
func ParseRawURL(rawURL, explicitHost, fallbackBaseURL string) (ParsedURL, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return ParsedURL{}, errors.New("url is required")
	}
	if len(trimmed) > MaxURLLength {
		return ParsedURL{}, fmt.Errorf("url exceeds max length %d", MaxURLLength)
	}

	if idx := strings.IndexByte(trimmed, '#'); idx >= 0 {
		trimmed = trimmed[:idx]
	}
	if trimmed == "" {
		return ParsedURL{}, errors.New("url is empty after fragment removal")
	}

	// Split raw query before url.Parse so RawQuery stays completely untouched.
	var beforeQuery, rawQuery string
	if qIdx := strings.IndexByte(trimmed, '?'); qIdx >= 0 {
		beforeQuery = trimmed[:qIdx]
		rawQuery = trimmed[qIdx+1:]
	} else {
		beforeQuery = trimmed
	}

	u, err := url.Parse(beforeQuery)
	if err != nil {
		return ParsedURL{}, fmt.Errorf("invalid url: %w", err)
	}
	if u.User != nil {
		return ParsedURL{}, errors.New("url must not contain userinfo credentials")
	}
	if u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https" {
		return ParsedURL{}, fmt.Errorf("unsupported url scheme %q", u.Scheme)
	}

	escapedPath := u.EscapedPath()
	if escapedPath == "" {
		escapedPath = "/"
	}
	if !strings.HasPrefix(escapedPath, "/") {
		escapedPath = "/" + escapedPath
	}
	normNoTrail := escapedPath
	if len(normNoTrail) > 1 && strings.HasSuffix(normNoTrail, "/") {
		normNoTrail = strings.TrimRight(normNoTrail, "/")
		if normNoTrail == "" {
			normNoTrail = "/"
		}
	}

	scheme := strings.ToLower(u.Scheme)
	host := strings.TrimSpace(explicitHost)
	if host == "" {
		host = u.Host
	}
	if (host == "" || scheme == "") && fallbackBaseURL != "" {
		if fb, fbErr := url.Parse(fallbackBaseURL); fbErr == nil {
			if host == "" {
				host = fb.Host
			}
			if scheme == "" {
				scheme = strings.ToLower(fb.Scheme)
			}
		}
	}

	params := parseRawQueryParams(rawQuery)
	canonicalQuery := canonicalizeQueryParams(params)

	return ParsedURL{
		Raw:                      trimmed,
		Scheme:                   scheme,
		Host:                     host,
		EscapedPath:              escapedPath,
		NormalizedPathNoTrailing: normNoTrail,
		RawQuery:                 rawQuery,
		CanonicalQueryKey:        canonicalQuery,
		QueryParams:              params,
	}, nil
}

func parseRawQueryParams(rawQuery string) []QueryParam {
	if rawQuery == "" {
		return nil
	}
	parts := strings.Split(rawQuery, "&")
	out := make([]QueryParam, 0, len(parts))
	for _, part := range parts {
		if part == "" {
			continue
		}
		if eq := strings.IndexByte(part, '='); eq >= 0 {
			rawKey := part[:eq]
			rawVal := part[eq+1:]
			key, err := url.QueryUnescape(rawKey)
			if err != nil {
				key = rawKey
			}
			// Preserve raw value when unescaping '+' would alter filter semantics unless needed;
			// decode %XX cleanly without converting '+' to space.
			val, err := url.PathUnescape(rawVal)
			if err != nil {
				val = rawVal
			}
			out = append(out, QueryParam{
				Key:       key,
				Value:     val,
				Raw:       part,
				HasEquals: true,
			})
		} else {
			key, err := url.QueryUnescape(part)
			if err != nil {
				key = part
			}
			out = append(out, QueryParam{
				Key:       key,
				Value:     "",
				Raw:       part,
				HasEquals: false,
			})
		}
	}
	return out
}

func canonicalizeQueryParams(params []QueryParam) string {
	if len(params) == 0 {
		return ""
	}
	tokens := make([]string, len(params))
	for i, p := range params {
		tokens[i] = p.Raw
	}
	sort.Strings(tokens)
	return strings.Join(tokens, "&")
}

// RebuildRawQuery reconstructs a raw query string from ordered QueryParams.
func RebuildRawQuery(params []QueryParam) string {
	if len(params) == 0 {
		return ""
	}
	parts := make([]string, len(params))
	for i, p := range params {
		parts[i] = p.Raw
	}
	return strings.Join(parts, "&")
}

func rebuildRawURL(u ParsedURL) string {
	base := u.EscapedPath
	if (strings.HasPrefix(u.Raw, "http://") || strings.HasPrefix(u.Raw, "https://")) && u.Scheme != "" && u.Host != "" {
		base = u.Scheme + "://" + u.Host + u.EscapedPath
	}
	if u.RawQuery != "" {
		return base + "?" + u.RawQuery
	}
	return base
}

// NormalizeRouteHint converts framework-style ':param' segments into canonical '{param}'.
func NormalizeRouteHint(hint string) string {
	trimmed := strings.TrimSpace(hint)
	if trimmed == "" {
		return ""
	}
	segs := strings.Split(trimmed, "/")
	for i, seg := range segs {
		if strings.HasPrefix(seg, ":") && len(seg) > 1 {
			segs[i] = "{" + seg[1:] + "}"
		}
	}
	return strings.Join(segs, "/")
}
