// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package recorder

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/TheZen46/tenantdiff/internal/trace"
)

type captureReadCloser struct {
	rc        io.ReadCloser
	limit     int
	mu        sync.Mutex
	buf       bytes.Buffer
	truncated bool
	closeOnce sync.Once
	onClose   func(data []byte, truncated bool)
}

func newCaptureReadCloser(rc io.ReadCloser, limit int, onClose func([]byte, bool)) *captureReadCloser {
	if rc == nil {
		rc = http.NoBody
	}
	return &captureReadCloser{rc: rc, limit: limit, onClose: onClose}
}

func (c *captureReadCloser) Read(p []byte) (int, error) {
	n, err := c.rc.Read(p)
	if n > 0 {
		c.mu.Lock()
		if !c.truncated {
			if rem := c.limit - c.buf.Len(); n <= rem {
				c.buf.Write(p[:n])
			} else {
				if rem > 0 {
					c.buf.Write(p[:rem])
				}
				c.truncated = true
			}
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *captureReadCloser) Close() error {
	err := c.rc.Close()
	c.closeOnce.Do(func() {
		if c.onClose != nil {
			c.onClose(c.snapshot())
		}
	})
	return err
}

func (c *captureReadCloser) snapshot() ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.truncated {
		return nil, true
	}
	if c.buf.Len() == 0 {
		return nil, false
	}
	out := make([]byte, c.buf.Len())
	copy(out, c.buf.Bytes())
	return out, false
}

func decodeRecordedResponseBody(raw []byte, trunc bool, contentEncoding string, maxBytes int) ([]byte, bool, bool, error) {
	if trunc {
		return nil, true, false, nil
	}
	switch contentEncoding {
	case "", "identity":
		if len(raw) > maxBytes {
			return nil, true, false, nil
		}
		return raw, false, false, nil
	case "gzip", "x-gzip":
		if len(raw) == 0 {
			return nil, false, false, nil
		}
		gz, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, true, false, err
		}
		defer gz.Close()
		decompressed, err := io.ReadAll(io.LimitReader(gz, int64(maxBytes)+1))
		if err != nil || len(decompressed) > maxBytes {
			return nil, true, true, err
		}
		return decompressed, false, true, nil
	default:
		return nil, true, false, nil
	}
}

func sanitizeRecordedBody(raw []byte, truncated bool, maxBytes int) (json.RawMessage, bool) {
	if truncated || len(raw) > maxBytes {
		return nil, true
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, false
	}
	if json.Valid(trimmed) {
		if redacted, changed, err := trace.RedactJSONBody(trimmed); err == nil {
			candidate := trimmed
			if changed {
				candidate = bytes.TrimSpace(redacted)
			}
			if len(candidate) > maxBytes {
				return nil, true
			}
			return json.RawMessage(bytes.Clone(candidate)), false
		}
	}
	if !utf8.Valid(trimmed) {
		return nil, false
	}
	text := string(trimmed)
	if _, matched := trace.MatchSecretPattern(text); matched {
		text = trace.RedactedSentinel
	}
	encoded, err := json.Marshal(text)
	if err != nil || len(encoded) > maxBytes {
		return nil, err == nil && len(encoded) > maxBytes
	}
	return json.RawMessage(encoded), false
}

func flattenAndRedactHeaders(h http.Header, excludeKey string) map[string]string {
	if len(h) == 0 {
		return nil
	}
	raw := make(map[string]string, len(h))
	for k, vals := range h {
		if strings.EqualFold(k, excludeKey) || len(vals) == 0 {
			continue
		}
		val := strings.Join(vals, ", ")
		if len(val) > trace.MaxHeaderValueBytes {
			val = val[:trace.MaxHeaderValueBytes]
		}
		raw[k] = val
		if len(raw) >= trace.MaxHeadersCount {
			break
		}
	}
	clean, _ := trace.RedactHeaders(raw)
	return clean
}
