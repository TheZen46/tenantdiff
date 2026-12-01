// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package recorder

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TheZen46/tenantdiff/internal/trace"
)

// ActorHeader identifies the logical recording actor on incoming requests and is stripped before upstream forwarding.
const ActorHeader = "X-TenantDiff-Actor"

// Options configures the passive HTTP/1.1 reverse proxy trace recorder.
type Options struct {
	UpstreamURL         string
	ListenAddr          string
	UnsafeBind          bool
	RewriteHost         bool
	UpstreamInsecureTLS bool
	DefaultActor        string
	OutputPath          string
	Output              io.Writer
	Append              bool
	MaxBodyBytes        int
	RecordErrors        bool
	OnError             func(error)
}

// Stats reports cumulative proxy recording counts using atomic snapshots.
type Stats struct {
	Recorded, SkippedNoise, SkippedNon2xx, SkippedStreaming, Truncated, WriteErrors int64
}

type exchangeCtxKey struct{}

type recordedExchange struct {
	actor, method, rawURL, host, resEncoding string
	reqHeaders, resHeaders                   map[string]string
	reqCapture                               *captureReadCloser
	status                                   int
}

// Recorder is a passive HTTP/1.1 reverse proxy that writes secret-redacted trace.jsonl lines.
type Recorder struct {
	upstream                                                       *url.URL
	upstreamBase, listenAddr, defaultActor                         string
	rewriteHost, recordErrors                                      bool
	maxBodyBytes                                                   int
	onError                                                        func(error)
	proxy                                                          *httputil.ReverseProxy
	writeMu, serverMu                                              sync.Mutex
	out                                                            io.Writer
	ownedFile                                                      *os.File
	server                                                         *http.Server
	inflight                                                       sync.WaitGroup
	seq                                                            atomic.Int64
	recorded, skippedNoise, skippedNon2xx, skippedStream, truncCnt atomic.Int64
	writeErrors                                                    atomic.Int64
}

// New validates Options and initializes a passive localhost Recorder.
func New(opts Options) (*Recorder, error) {
	up, listenAddr, maxBody, err := validateOptions(opts)
	if err != nil {
		return nil, err
	}
	out := opts.Output
	var ownedFile *os.File
	if opts.OutputPath != "" {
		flags := os.O_CREATE | os.O_WRONLY | os.O_TRUNC
		if opts.Append {
			flags = os.O_CREATE | os.O_WRONLY | os.O_APPEND
		}
		if ownedFile, err = os.OpenFile(opts.OutputPath, flags, 0o600); err != nil {
			return nil, fmt.Errorf("open trace output %q: %w", opts.OutputPath, err)
		}
		out = ownedFile
	}
	r := &Recorder{
		upstream: up, upstreamBase: up.Scheme + "://" + up.Host, listenAddr: listenAddr,
		rewriteHost: opts.RewriteHost, defaultActor: strings.TrimSpace(opts.DefaultActor),
		maxBodyBytes: maxBody, recordErrors: opts.RecordErrors, onError: opts.OnError,
		out: out, ownedFile: ownedFile,
	}
	tr := &http.Transport{DisableCompression: true, ForceAttemptHTTP2: false, ResponseHeaderTimeout: 30 * time.Second}
	if opts.UpstreamInsecureTLS {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	r.proxy = &httputil.ReverseProxy{Transport: tr, Rewrite: r.rewriteRequest, ModifyResponse: r.modifyResponse}
	return r, nil
}

func validateOptions(opts Options) (*url.URL, string, int, error) {
	up, err := url.Parse(strings.TrimSpace(opts.UpstreamURL))
	if err != nil || up.Host == "" || (up.Scheme != "http" && up.Scheme != "https") {
		return nil, "", 0, fmt.Errorf("invalid upstream URL %q: must be http or https with host", opts.UpstreamURL)
	}
	if up.User != nil {
		return nil, "", 0, errors.New("upstream URL must not contain userinfo credentials")
	}
	listenAddr := strings.TrimSpace(opts.ListenAddr)
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}
	if !opts.UnsafeBind {
		host, _, err := net.SplitHostPort(listenAddr)
		ip := net.ParseIP(host)
		if err != nil || (!strings.EqualFold(strings.TrimSpace(host), "localhost") && (ip == nil || !ip.IsLoopback())) {
			return nil, "", 0, fmt.Errorf("listen address %q is not loopback; pass UnsafeBind to override", listenAddr)
		}
	}
	if (opts.OutputPath == "") == (opts.Output == nil) {
		return nil, "", 0, errors.New("exactly one of OutputPath or Output must be set")
	}
	if opts.DefaultActor != "" && !trace.IsValidActor(opts.DefaultActor) {
		return nil, "", 0, fmt.Errorf("invalid DefaultActor %q", opts.DefaultActor)
	}
	maxBody := opts.MaxBodyBytes
	if maxBody == 0 {
		maxBody = trace.MaxBodyBytes
	} else if maxBody < 0 {
		return nil, "", 0, fmt.Errorf("MaxBodyBytes must be >= 0, got %d", maxBody)
	}
	return up, listenAddr, maxBody, nil
}

// Handler returns the http.Handler implementing passive trace recording.
func (r *Recorder) Handler() http.Handler { return r }

// Start binds the listener and begins serving HTTP traffic in a background goroutine.
func (r *Recorder) Start() (string, error) {
	ln, err := net.Listen("tcp", r.listenAddr)
	if err != nil {
		return "", fmt.Errorf("listen %q: %w", r.listenAddr, err)
	}
	srv := &http.Server{Handler: r, ReadHeaderTimeout: 10 * time.Second}
	r.serverMu.Lock()
	r.server = srv
	r.serverMu.Unlock()
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && r.onError != nil {
			r.onError(err)
		}
	}()
	return ln.Addr().String(), nil
}

// Close gracefully drains active proxy requests and closes the output file if opened by New.
func (r *Recorder) Close(ctx context.Context) error {
	r.serverMu.Lock()
	srv := r.server
	r.server = nil
	r.serverMu.Unlock()

	var errs []error
	if srv != nil {
		if err := srv.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if tr, ok := r.proxy.Transport.(*http.Transport); ok {
		tr.CloseIdleConnections()
	}
	r.inflight.Wait()
	r.writeMu.Lock()
	defer r.writeMu.Unlock()
	if r.ownedFile != nil {
		if err := r.ownedFile.Close(); err != nil {
			errs = append(errs, err)
		}
		r.ownedFile = nil
	}
	return errors.Join(errs...)
}

// Stats returns a snapshot of recording and filtering counters.
func (r *Recorder) Stats() Stats {
	return Stats{
		Recorded:         r.recorded.Load(),
		SkippedNoise:     r.skippedNoise.Load(),
		SkippedNon2xx:    r.skippedNon2xx.Load(),
		SkippedStreaming: r.skippedStream.Load(),
		Truncated:        r.truncCnt.Load(),
		WriteErrors:      r.writeErrors.Load(),
	}
}

// ServeHTTP forwards requests transparently while capturing eligible traffic.
func (r *Recorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.inflight.Add(1)
	defer r.inflight.Done()

	if req.Header.Get("Upgrade") != "" && strings.Contains(strings.ToLower(req.Header.Get("Connection")), "upgrade") {
		r.skippedStream.Add(1)
		r.proxy.ServeHTTP(w, req)
		return
	}
	rawURL := req.URL.RequestURI()
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	actor := strings.TrimSpace(req.Header.Get(ActorHeader))
	if actor == "" {
		actor = r.defaultActor
	}
	if !trace.IsValidActor(actor) || !trace.IsAllowedMethod(method) || method == "OPTIONS" || method == "CONNECT" || method == "TRACE" {
		r.skippedNoise.Add(1)
		r.proxy.ServeHTTP(w, req)
		return
	}
	parsed, err := trace.ParseRawURL(rawURL, req.Host, r.upstreamBase)
	if err != nil || trace.IsAuthOrStaticNoise(parsed.NormalizedPathNoTrailing) {
		r.skippedNoise.Add(1)
		r.proxy.ServeHTTP(w, req)
		return
	}
	var reqCap *captureReadCloser
	if req.Body != nil && req.Body != http.NoBody {
		reqCap = newCaptureReadCloser(req.Body, r.maxBodyBytes, nil)
		req.Body = reqCap
	}
	ex := &recordedExchange{
		actor: actor, method: method, rawURL: rawURL, host: req.Host,
		reqHeaders: flattenAndRedactHeaders(req.Header, ActorHeader), reqCapture: reqCap,
	}
	r.proxy.ServeHTTP(w, req.WithContext(context.WithValue(req.Context(), exchangeCtxKey{}, ex)))
}

func (r *Recorder) rewriteRequest(pr *httputil.ProxyRequest) {
	pr.Out.URL.Scheme, pr.Out.URL.Host = r.upstream.Scheme, r.upstream.Host
	if base := strings.TrimRight(r.upstream.Path, "/"); base != "" {
		pr.Out.URL.Path = base + pr.In.URL.Path
		if pr.In.URL.RawPath != "" {
			pr.Out.URL.RawPath = strings.TrimRight(r.upstream.EscapedPath(), "/") + pr.In.URL.RawPath
		}
	}
	if r.rewriteHost {
		pr.Out.Host = r.upstream.Host
	} else {
		pr.Out.Host = pr.In.Host
	}
	if ae := pr.Out.Header.Get("Accept-Encoding"); ae != "" {
		pr.Out.Header.Set("Accept-Encoding", filterAcceptEncoding(ae))
	}
	pr.Out.Header.Del(ActorHeader)
}

func filterAcceptEncoding(raw string) string {
	var kept []string
	for _, part := range strings.Split(raw, ",") {
		enc := strings.ToLower(strings.TrimSpace(strings.Split(part, ";")[0]))
		if enc == "gzip" || enc == "x-gzip" || enc == "identity" {
			kept = append(kept, strings.TrimSpace(part))
		}
	}
	if len(kept) == 0 {
		return "gzip, identity"
	}
	return strings.Join(kept, ", ")
}

func (r *Recorder) modifyResponse(resp *http.Response) error {
	ex, ok := resp.Request.Context().Value(exchangeCtxKey{}).(*recordedExchange)
	if !ok || ex == nil {
		return nil
	}
	if strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream") {
		r.skippedStream.Add(1)
		return nil
	}
	if !r.recordErrors && (resp.StatusCode < 200 || resp.StatusCode > 299) {
		r.skippedNon2xx.Add(1)
		return nil
	}
	ex.status = resp.StatusCode
	ex.resHeaders = flattenAndRedactHeaders(resp.Header, "")
	ex.resEncoding = strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
	resCap := r.maxBodyBytes
	if ex.resEncoding == "gzip" || ex.resEncoding == "x-gzip" {
		resCap = r.maxBodyBytes + 16*1024
	}
	resp.Body = newCaptureReadCloser(resp.Body, resCap, func(resRaw []byte, resTrunc bool) {
		r.finalizeExchange(ex, resRaw, resTrunc)
	})
	return nil
}

func (r *Recorder) finalizeExchange(ex *recordedExchange, resRaw []byte, resTrunc bool) {
	var reqRaw []byte
	var reqTrunc bool
	if ex.reqCapture != nil {
		reqRaw, reqTrunc = ex.reqCapture.snapshot()
	}
	decodedRes, decTrunc, decompressed, err := decodeRecordedResponseBody(resRaw, resTrunc, ex.resEncoding, r.maxBodyBytes)
	if err != nil && r.onError != nil {
		r.onError(fmt.Errorf("decode %s response for %s %s: %w", ex.resEncoding, ex.method, ex.rawURL, err))
	}
	resTrunc = resTrunc || decTrunc
	resHeaders := ex.resHeaders
	if decompressed && len(resHeaders) > 0 {
		delete(resHeaders, "content-encoding")
		if len(resHeaders) == 0 {
			resHeaders = nil
		}
	}
	reqBody, reqBodyTrunc := sanitizeRecordedBody(reqRaw, reqTrunc, r.maxBodyBytes)
	resBody, resBodyTrunc := sanitizeRecordedBody(decodedRes, resTrunc, r.maxBodyBytes)
	isTruncated := reqTrunc || resTrunc || reqBodyTrunc || resBodyTrunc
	if isTruncated {
		reqBody, resBody = nil, nil
		r.truncCnt.Add(1)
	}
	cleanURL, _ := trace.RedactRawURL(ex.rawURL)
	schemaV, seq := trace.SupportedSchemaV, int(r.seq.Add(1))
	wire := trace.WireRecord{
		Actor: ex.actor, Method: ex.method, URL: cleanURL, Status: ex.status,
		ReqBody: reqBody, ResBody: resBody, Host: ex.host,
		ReqHeaders: ex.reqHeaders, ResHeaders: resHeaders,
		Seq: &seq, Truncated: isTruncated, SchemaV: &schemaV,
	}
	line, err := json.Marshal(wire)
	if err == nil && len(line)+1 > trace.MaxLineBytes {
		wire.ReqBody, wire.ResBody, wire.Truncated = nil, nil, true
		if !isTruncated {
			r.truncCnt.Add(1)
		}
		line, err = json.Marshal(wire)
	}
	if err != nil {
		r.recordWriteErr(err)
		return
	}
	r.writeMu.Lock()
	_, writeErr := r.out.Write(append(line, '\n'))
	r.writeMu.Unlock()
	if writeErr != nil {
		r.recordWriteErr(writeErr)
		return
	}
	r.recorded.Add(1)
}

func (r *Recorder) recordWriteErr(err error) {
	r.writeErrors.Add(1)
	if r.onError != nil && err != nil {
		r.onError(err)
	}
}
