// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package trace

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
)

var (
	validActorPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
	allowedMethods    = map[string]struct{}{
		"GET":     {},
		"HEAD":    {},
		"OPTIONS": {},
		"POST":    {},
		"PUT":     {},
		"PATCH":   {},
		"DELETE":  {},
	}
	knownTopLevelKeys = map[string]struct{}{
		"actor":       {},
		"method":      {},
		"url":         {},
		"status":      {},
		"res_body":    {},
		"req_body":    {},
		"host":        {},
		"req_headers": {},
		"res_headers": {},
		"route_hint":  {},
		"test_name":   {},
		"seq":         {},
		"truncated":   {},
		"schema_v":    {},
	}
	staticExtensions = map[string]struct{}{
		".js":    {},
		".css":   {},
		".map":   {},
		".png":   {},
		".jpg":   {},
		".jpeg":  {},
		".gif":   {},
		".svg":   {},
		".ico":   {},
		".woff":  {},
		".woff2": {},
		".ttf":   {},
	}
	authPathExact = map[string]struct{}{
		"/login":        {},
		"/logout":       {},
		"/signin":       {},
		"/signout":      {},
		"/auth/token":   {},
		"/auth/refresh": {},
		"/csrf-token":   {},
	}
)

type rawLine struct {
	Actor      string            `json:"actor"`
	Method     string            `json:"method"`
	URL        string            `json:"url"`
	Status     *int              `json:"status"`
	ResBody    json.RawMessage   `json:"res_body"`
	ReqBody    json.RawMessage   `json:"req_body"`
	Host       string            `json:"host"`
	ReqHeaders map[string]string `json:"req_headers"`
	ResHeaders map[string]string `json:"res_headers"`
	RouteHint  string            `json:"route_hint"`
	TestName   string            `json:"test_name"`
	Seq        *int              `json:"seq"`
	Truncated  bool              `json:"truncated"`
	SchemaV    *int              `json:"schema_v"`
}

// ParseFile reads and validates a trace.jsonl file.
func ParseFile(filePath string, opts ParseOptions) (*ParseResult, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, fmt.Errorf("open trace %q: %w", filePath, err)
	}
	defer f.Close()
	return ParseReader(f, opts)
}

// ParseReader streams NDJSON lines from r, enforces Secret-Tripwire, validates v1.0 limits,
// and partitions records into eligible JSON exchanges and explicit SkippedRecord entries.
func ParseReader(r io.Reader, opts ParseOptions) (*ParseResult, error) {
	res := &ParseResult{}
	unknownKeys := make(map[string]struct{})
	reader := bufio.NewReaderSize(r, 64*1024)

	fallbackBaseURL := opts.BaseURLOverride
	if fallbackBaseURL == "" && opts.Config != nil {
		fallbackBaseURL = opts.Config.Target.BaseURL
	}

	lineNum := 0
	for {
		lineBytes, err := readBoundedLine(reader, MaxLineBytes)
		if err != nil && !errors.Is(err, io.EOF) {
			return res, fmt.Errorf("line %d: %w", lineNum+1, err)
		}
		if errors.Is(err, io.EOF) && len(lineBytes) == 0 {
			break
		}
		lineNum++

		trimmed := bytes.TrimSpace(lineBytes)
		if len(trimmed) == 0 {
			if errors.Is(err, io.EOF) {
				break
			}
			continue
		}
		res.TotalLines++

		rec, skip, hits, lineErr := parseSingleLine(lineNum, trimmed, opts, fallbackBaseURL, unknownKeys)
		if lineErr != nil {
			return res, lineErr
		}
		if len(hits) > 0 {
			res.TripwireHits = append(res.TripwireHits, hits...)
		}
		if skip != nil {
			res.Skipped = append(res.Skipped, *skip)
		} else if rec != nil {
			res.Records = append(res.Records, *rec)
		}

		if errors.Is(err, io.EOF) {
			break
		}
	}

	if len(unknownKeys) > 0 {
		keys := make([]string, 0, len(unknownKeys))
		for k := range unknownKeys {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		res.Warnings = append(res.Warnings, fmt.Sprintf("ignored unknown trace.jsonl field(s): %s", strings.Join(keys, ", ")))
	}

	if opts.StrictSecrets && len(res.TripwireHits) > 0 {
		return res, &SecretTripwireError{Hits: res.TripwireHits}
	}
	return res, nil
}

func readBoundedLine(reader *bufio.Reader, maxBytes int) ([]byte, error) {
	var buf []byte
	for {
		frag, err := reader.ReadSlice('\n')
		buf = append(buf, frag...)
		if len(buf) > maxBytes {
			return nil, fmt.Errorf("line exceeds maximum allowed size of %d bytes", maxBytes)
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return buf, err
		}
	}
}

func parseSingleLine(lineNum int, line []byte, opts ParseOptions, fallbackBaseURL string, unknownKeys map[string]struct{}) (*Record, *SkippedRecord, []TripwireHit, error) {
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(line, &rawMap); err != nil {
		return nil, nil, nil, fmt.Errorf("line %d: invalid JSON object: %w", lineNum, err)
	}
	for k := range rawMap {
		if _, known := knownTopLevelKeys[k]; !known {
			unknownKeys[k] = struct{}{}
		}
	}

	var rl rawLine
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	if err := dec.Decode(&rl); err != nil {
		return nil, nil, nil, fmt.Errorf("line %d: decode trace record: %w", lineNum, err)
	}

	schemaV := SupportedSchemaV
	if rl.SchemaV != nil {
		schemaV = *rl.SchemaV
	}
	if schemaV < 1 || schemaV > SupportedSchemaV {
		return nil, nil, nil, fmt.Errorf("line %d: unsupported schema_v %d (supported: %d)", lineNum, schemaV, SupportedSchemaV)
	}

	actor := strings.TrimSpace(rl.Actor)
	if !validActorPattern.MatchString(actor) {
		return nil, nil, nil, fmt.Errorf("line %d: invalid or missing actor %q", lineNum, rl.Actor)
	}
	if opts.Config != nil && actor != "anonymous" {
		if _, ok := opts.Config.Actors[actor]; !ok {
			return nil, nil, nil, fmt.Errorf("line %d: unknown actor %q not declared in config", lineNum, actor)
		}
	}

	method := strings.ToUpper(strings.TrimSpace(rl.Method))
	if method == "" {
		return nil, nil, nil, fmt.Errorf("line %d: method is required", lineNum)
	}
	if rl.Status == nil || *rl.Status < 100 || *rl.Status > 599 {
		return nil, nil, nil, fmt.Errorf("line %d: status must be an integer between 100 and 599", lineNum)
	}
	status := *rl.Status

	if len(rl.Host) > 255 {
		return nil, nil, nil, fmt.Errorf("line %d: host exceeds max length 255", lineNum)
	}
	if len(rl.RouteHint) > MaxRouteHintLength {
		return nil, nil, nil, fmt.Errorf("line %d: route_hint exceeds max length %d", lineNum, MaxRouteHintLength)
	}
	if len(rl.TestName) > MaxTestNameLength {
		return nil, nil, nil, fmt.Errorf("line %d: test_name exceeds max length %d", lineNum, MaxTestNameLength)
	}
	if err := validateHeaderBounds(lineNum, "req_headers", rl.ReqHeaders); err != nil {
		return nil, nil, nil, err
	}
	if err := validateHeaderBounds(lineNum, "res_headers", rl.ResHeaders); err != nil {
		return nil, nil, nil, err
	}

	seq := lineNum
	if rl.Seq != nil {
		if *rl.Seq < 0 {
			return nil, nil, nil, fmt.Errorf("line %d: seq must be >= 0", lineNum)
		}
		seq = *rl.Seq
	}

	parsedURL, err := ParseRawURL(rl.URL, rl.Host, fallbackBaseURL)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("line %d: %w", lineNum, err)
	}

	// Enforce Secret-Tripwire BEFORE skip filtering so secrets in skipped/401/login lines are caught.
	reqBody := rl.ReqBody
	hits, cleanReqH, cleanResH := inspectAndRedactLine(lineNum, &parsedURL, rl.ReqHeaders, rl.ResHeaders, &reqBody)

	// Eligibility filters in deterministic order.
	if rl.Truncated || exceedsBodyCap(reqBody) || exceedsBodyCap(rl.ResBody) {
		return nil, &SkippedRecord{Line: lineNum, Actor: actor, Method: method, URL: parsedURL.Raw, Status: status, Reason: SkipReasonBodyTruncated}, hits, nil
	}
	if _, ok := allowedMethods[method]; !ok {
		return nil, &SkippedRecord{Line: lineNum, Actor: actor, Method: method, URL: parsedURL.Raw, Status: status, Reason: SkipReasonUnsupportedMethod}, hits, nil
	}
	if method == "OPTIONS" || method == "CONNECT" || method == "TRACE" || IsAuthOrStaticNoise(parsedURL.NormalizedPathNoTrailing) {
		return nil, &SkippedRecord{Line: lineNum, Actor: actor, Method: method, URL: parsedURL.Raw, Status: status, Reason: SkipReasonAuthOrStaticNoise}, hits, nil
	}
	if status < 200 || status > 299 {
		return nil, &SkippedRecord{Line: lineNum, Actor: actor, Method: method, URL: parsedURL.Raw, Status: status, Reason: SkipReasonNon2xx}, hits, nil
	}

	contentType := cleanResH["content-type"]
	isJSONCT := contentType == "" || IsJSONContentType(contentType)
	mutationExempt := isMutationResponseExempt(method, status)
	if !isJSONCT && !mutationExempt {
		return nil, &SkippedRecord{Line: lineNum, Actor: actor, Method: method, URL: parsedURL.Raw, Status: status, Reason: SkipReasonNonJSONPayload}, hits, nil
	}

	resBodyTrimmed := bytes.TrimSpace(rl.ResBody)
	var leaves []JSONLeaf
	if isJSONCT && len(resBodyTrimmed) > 0 && !bytes.Equal(resBodyTrimmed, []byte("null")) {
		// Reject string-encoded non-JSON bodies (e.g., raw HTML/CSV passed without content-type),
		// except on PUT/PATCH/DELETE 200/201/204 where v0.1 JSON inspection applies to GET read-back.
		if resBodyTrimmed[0] == '"' && contentType == "" {
			if !mutationExempt {
				return nil, &SkippedRecord{Line: lineNum, Actor: actor, Method: method, URL: parsedURL.Raw, Status: status, Reason: SkipReasonNonJSONPayload}, hits, nil
			}
		} else {
			var flatErr error
			leaves, flatErr = FlattenJSON(resBodyTrimmed)
			if flatErr != nil && !mutationExempt {
				return nil, &SkippedRecord{Line: lineNum, Actor: actor, Method: method, URL: parsedURL.Raw, Status: status, Reason: SkipReasonNonJSONPayload}, hits, nil
			}
		}
	}

	rec := &Record{
		Line:       lineNum,
		Actor:      actor,
		Method:     method,
		URL:        parsedURL,
		Status:     status,
		ReqHeaders: cleanReqH,
		ResHeaders: cleanResH,
		ReqBody:    reqBody,
		ResBody:    rl.ResBody,
		ResLeaves:  leaves,
		RouteHint:  NormalizeRouteHint(rl.RouteHint),
		TestName:   strings.TrimSpace(rl.TestName),
		Seq:        seq,
		SchemaV:    schemaV,
	}
	return rec, nil, hits, nil
}

func validateHeaderBounds(lineNum int, field string, h map[string]string) error {
	if len(h) > MaxHeadersCount {
		return fmt.Errorf("line %d: %s exceeds max %d entries", lineNum, field, MaxHeadersCount)
	}
	for k, v := range h {
		if len(v) > MaxHeaderValueBytes {
			return fmt.Errorf("line %d: %s[%q] exceeds max %d bytes", lineNum, field, k, MaxHeaderValueBytes)
		}
	}
	return nil
}

func exceedsBodyCap(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return false
	}
	return len(trimmed) > MaxBodyBytes
}

// IsValidActor reports whether actor matches the canonical schema_v=1 identifier syntax.
func IsValidActor(actor string) bool {
	return validActorPattern.MatchString(strings.TrimSpace(actor))
}

// IsAllowedMethod reports whether method is supported by trace.jsonl.
func IsAllowedMethod(method string) bool {
	_, ok := allowedMethods[strings.ToUpper(strings.TrimSpace(method))]
	return ok
}

// IsAuthOrStaticNoise reports whether normPath matches excluded login/oauth/static-asset routes.
func IsAuthOrStaticNoise(normPath string) bool {
	lower := strings.ToLower(normPath)
	if _, ok := authPathExact[lower]; ok {
		return true
	}
	if strings.HasPrefix(lower, "/oauth/") || strings.HasPrefix(lower, "/.well-known/") {
		return true
	}
	ext := strings.ToLower(path.Ext(lower))
	if _, ok := staticExtensions[ext]; ok {
		return true
	}
	return false
}

// IsJSONContentType reports whether ct identifies application/json or +json payloads.
func IsJSONContentType(ct string) bool {
	mediaType := strings.ToLower(strings.TrimSpace(strings.Split(ct, ";")[0]))
	return mediaType == "application/json" || strings.HasSuffix(mediaType, "+json")
}

func isMutationResponseExempt(method string, status int) bool {
	switch method {
	case "PUT", "PATCH", "DELETE":
		return status == 200 || status == 201 || status == 204
	default:
		return false
	}
}
