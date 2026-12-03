// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package har

import "github.com/TheZen46/tenantdiff/internal/trace"

// DefaultActorHeader is the default HTTP request header read to assign a logical actor per HAR entry.
const DefaultActorHeader = "X-TenantDiff-Actor"

// Archive models the top-level HTTP Archive (HAR 1.2) JSON document.
type Archive struct {
	Log Log `json:"log"`
}

// Log contains the chronological HAR entries recorded by a browser or proxy.
type Log struct {
	Version string  `json:"version"`
	Entries []Entry `json:"entries"`
}

// Entry represents a single HTTP request/response exchange in HAR 1.2.
type Entry struct {
	Request  Request  `json:"request"`
	Response Response `json:"response"`
}

// Request describes an HTTP request captured inside a HAR 1.2 entry.
type Request struct {
	Method   string    `json:"method"`
	URL      string    `json:"url"`
	Headers  []Header  `json:"headers,omitempty"`
	PostData *PostData `json:"postData,omitempty"`
}

// PostData carries a captured HTTP request payload.
type PostData struct {
	MimeType string `json:"mimeType,omitempty"`
	Text     string `json:"text,omitempty"`
}

// Response describes an HTTP response captured inside a HAR 1.2 entry.
type Response struct {
	Status  int      `json:"status"`
	Headers []Header `json:"headers,omitempty"`
	Content Content  `json:"content"`
}

// Content stores a response body (plain text or base64-encoded) inside HAR 1.2.
type Content struct {
	Size     int    `json:"size,omitempty"`
	MimeType string `json:"mimeType,omitempty"`
	Text     string `json:"text,omitempty"`
	Encoding string `json:"encoding,omitempty"`
}

// Header models one name/value pair inside HAR headers arrays.
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// ConvertOptions configures filtering, actor mapping, and body bounds for HAR-to-trace conversion.
type ConvertOptions struct {
	DefaultActor  string
	ActorHeader   string
	ActorHostMap  map[string]string
	TargetHosts   []string
	MaxBodyBytes  int
	IncludeNon2xx bool
}

// Summary reports exact counts of written and skipped HAR entries.
type Summary struct {
	TotalEntries        int `json:"total_entries"`
	Written             int `json:"written"`
	SkippedStatic       int `json:"skipped_static"`
	SkippedExternalHost int `json:"skipped_external_host"`
	SkippedMethod       int `json:"skipped_method"`
	SkippedNon2xx       int `json:"skipped_non2xx"`
	SkippedNonJSON      int `json:"skipped_non_json"`
	SkippedBinary       int `json:"skipped_binary"`
	SkippedNoActor      int `json:"skipped_no_actor"`
	Truncated           int `json:"truncated"`
	RedactedSecrets     int `json:"redacted_secrets"`
}

func (o *ConvertOptions) normalized() ConvertOptions {
	out := *o
	if out.ActorHeader == "" {
		out.ActorHeader = DefaultActorHeader
	}
	if out.MaxBodyBytes <= 0 {
		out.MaxBodyBytes = trace.MaxBodyBytes
	}
	return out
}
