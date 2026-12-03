// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/TheZen46/tenantdiff/internal/config"
	"github.com/TheZen46/tenantdiff/internal/executor"
	"github.com/TheZen46/tenantdiff/internal/recorder"
	"github.com/TheZen46/tenantdiff/internal/report"
	"github.com/TheZen46/tenantdiff/internal/trace"
)

// Build metadata variables injected via -ldflags at release time.
var (
	Version = "0.1.0-dev"
	Commit  = "unknown"
	Date    = "unknown"
)

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	switch args[0] {
	case "record":
		return runRecord(ctx, args[1:], stderr)
	case "import-har":
		return runImportHAR(args[1:], stdout, stderr)
	case "baseline":
		return runBaseline(args[1:], stdout, stderr)
	case "check":
		return runCheck(ctx, args[1:], stdout, stderr)
	case "version":
		return runVersion(stdout)
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: tenantdiff <command> [flags]")
	fmt.Fprintln(w, "Commands:")
	fmt.Fprintln(w, "  record      Start passive localhost HTTP proxy to record trace.jsonl")
	fmt.Fprintln(w, "  import-har  Convert a HAR 1.2 archive into a redacted trace.jsonl file")
	fmt.Fprintln(w, "  check       Run differential multi-tenant authorization check")
	fmt.Fprintln(w, "  baseline    Manage tenantdiff.baseline.json (init, verify, prune)")
	fmt.Fprintln(w, "  version     Print version and build metadata")
}

func runVersion(stdout io.Writer) int {
	commit, date, goVer := Commit, Date, "unknown"
	if info, ok := debug.ReadBuildInfo(); ok {
		if info.GoVersion != "" {
			goVer = info.GoVersion
		}
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				if commit == "unknown" && s.Value != "" {
					commit = s.Value
				}
			case "vcs.time":
				if date == "unknown" && s.Value != "" {
					date = s.Value
				}
			}
		}
	}
	fmt.Fprintf(stdout, "tenantdiff %s (commit=%s, date=%s, go=%s)\n", Version, commit, date, goVer)
	return 0
}

func runRecord(ctx context.Context, args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("record", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var upstream, listenAddr, outPath, actor string
	var unsafeBind, rewriteHost, insecureTLS, appendOut bool
	fs.StringVar(&upstream, "upstream", "", "Target upstream http/https base URL (required)")
	fs.StringVar(&listenAddr, "listen", "127.0.0.1:8081", "Local proxy listen address")
	fs.StringVar(&outPath, "out", "", "Output trace.jsonl file path (required)")
	fs.StringVar(&actor, "actor", "", "Default logical actor ID when header is omitted")
	fs.BoolVar(&unsafeBind, "unsafe-bind", false, "Allow non-loopback listen addresses")
	fs.BoolVar(&rewriteHost, "rewrite-host", false, "Rewrite Host header to upstream host")
	fs.BoolVar(&insecureTLS, "upstream-insecure-tls", false, "Skip TLS verification for upstream HTTPS")
	fs.BoolVar(&appendOut, "append", false, "Append to existing trace file instead of truncating")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(upstream) == "" || strings.TrimSpace(outPath) == "" {
		fmt.Fprintln(stderr, "error: --upstream and --out are required")
		return 2
	}

	rec, err := recorder.New(recorder.Options{
		UpstreamURL:         upstream,
		ListenAddr:          listenAddr,
		UnsafeBind:          unsafeBind,
		RewriteHost:         rewriteHost,
		UpstreamInsecureTLS: insecureTLS,
		DefaultActor:        actor,
		OutputPath:          outPath,
		Append:              appendOut,
		OnError:             func(e error) { fmt.Fprintf(stderr, "recorder error: %v\n", e) },
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	addr, err := rec.Start()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	fmt.Fprintf(stderr, "tenantdiff record listening on http://%s -> %s (out=%s)\n", addr, upstream, outPath)

	sigCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-sigCtx.Done()

	closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	closeErr := rec.Close(closeCtx)
	st := rec.Stats()
	fmt.Fprintf(stderr, "tenantdiff record stopped: recorded=%d skipped_noise=%d skipped_non2xx=%d skipped_streaming=%d truncated=%d write_errors=%d\n",
		st.Recorded, st.SkippedNoise, st.SkippedNon2xx, st.SkippedStreaming, st.Truncated, st.WriteErrors)
	if closeErr != nil || st.WriteErrors > 0 {
		if closeErr != nil {
			fmt.Fprintf(stderr, "error closing recorder: %v\n", closeErr)
		}
		return 2
	}
	return 0
}

func runCheck(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var cfgPath, traceAPath, traceBPath, profile, baselinePath, format, outPath, baseURL, sarifMinSeverity string
	var maxInconclusive float64
	var allowUnverifiedAuth, allowMutations, strictSecretsFlag, insecureTLS bool
	var workers int
	var budget, asyncWait time.Duration

	fs.StringVar(&cfgPath, "config", "", "Path to tenantdiff.yaml (required)")
	fs.StringVar(&traceAPath, "trace-a", "", "Path to source actor trace.jsonl (required)")
	fs.StringVar(&traceBPath, "trace-b", "", "Optional path to peer actor trace.jsonl")
	fs.StringVar(&profile, "profile", "pr-gate", "Execution profile: pr-gate or nightly-deep")
	fs.StringVar(&baselinePath, "baseline", "", "Optional baseline JSON path (defaults to policy.baseline)")
	fs.StringVar(&format, "format", "terminal", "Output format: terminal, json, or sarif")
	fs.StringVar(&sarifMinSeverity, "sarif-min-severity", "confirmed", "Minimum SARIF severity level: confirmed or suspected")
	fs.StringVar(&outPath, "out", "", "Optional file path for rendered report")
	fs.Float64Var(&maxInconclusive, "max-inconclusive", -1, "Override policy.max_inconclusive_ratio [0.0..1.0]")
	fs.BoolVar(&allowUnverifiedAuth, "allow-unverified-auth", false, "Allow missing verify_url when Trace_B is absent")
	fs.BoolVar(&allowMutations, "allow-mutations", false, "Enable experimental GET-paired PUT/PATCH/DELETE/POST-sub-action mutation probes")
	fs.DurationVar(&asyncWait, "async-wait", 2*time.Second, "Bounded async wait window for 202 Accepted mutations (e.g. 2s)")
	fs.StringVar(&baseURL, "base-url", "", "Override target.base_url at runtime")
	fs.IntVar(&workers, "workers", 0, "Override concurrent worker count (0 uses profile default)")
	fs.DurationVar(&budget, "budget", 0, "Override run timeout budget (0 uses profile default)")
	fs.BoolVar(&strictSecretsFlag, "strict", false, "Fail exit 2 if Secret-Tripwire detects credentials in traces")
	fs.BoolVar(&insecureTLS, "insecure-tls", false, "Skip TLS verification when probing target")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	maxIncSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "max-inconclusive" {
			maxIncSet = true
		}
	})

	if strings.TrimSpace(cfgPath) == "" || strings.TrimSpace(traceAPath) == "" {
		fmt.Fprintln(stderr, "error: --config and --trace-a are required")
		return 2
	}
	if profile != "pr-gate" && profile != "nightly-deep" {
		fmt.Fprintf(stderr, "error: invalid --profile %q (must be pr-gate or nightly-deep)\n", profile)
		return 2
	}
	if format != "terminal" && format != "json" && format != "sarif" {
		fmt.Fprintf(stderr, "error: invalid --format %q (must be terminal, json, or sarif)\n", format)
		return 2
	}
	if sarifMinSeverity != "confirmed" && sarifMinSeverity != "suspected" {
		fmt.Fprintf(stderr, "error: invalid --sarif-min-severity %q (must be confirmed or suspected)\n", sarifMinSeverity)
		return 2
	}
	if maxIncSet && (maxInconclusive < 0 || maxInconclusive > 1) {
		fmt.Fprintf(stderr, "error: --max-inconclusive must be between 0.0 and 1.0, got %g\n", maxInconclusive)
		return 2
	}
	if workers < 0 || budget < 0 || asyncWait < 0 {
		fmt.Fprintln(stderr, "error: --workers, --budget, and --async-wait must be >= 0")
		return 2
	}

	cfg, err := config.LoadConfig(cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	if maxIncSet {
		val := maxInconclusive
		cfg.Policy.MaxInconclusiveRatio = &val
	}
	if strings.TrimSpace(baselinePath) == "" {
		baselinePath = cfg.Policy.Baseline
	}
	baseline, err := config.LoadBaseline(baselinePath)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	strictSecrets := strictSecretsFlag || report.DetectCI()
	parsedA, err := trace.ParseFile(traceAPath, trace.ParseOptions{
		Config:          cfg,
		StrictSecrets:   strictSecrets,
		BaseURLOverride: baseURL,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: parse --trace-a: %v\n", err)
		return 2
	}
	if !strictSecrets && len(parsedA.TripwireHits) > 0 {
		fmt.Fprintf(stderr, "warning: detected %d redacted secret pattern(s) in trace-a (re-run with --strict to enforce exit 2)\n", len(parsedA.TripwireHits))
	}
	if len(parsedA.Records) == 0 {
		fmt.Fprintln(stderr, "error: --trace-a contains 0 eligible 2xx JSON records")
		return 2
	}

	var traceBRecs []trace.Record
	if strings.TrimSpace(traceBPath) != "" {
		parsedB, err := trace.ParseFile(traceBPath, trace.ParseOptions{
			Config:          cfg,
			StrictSecrets:   strictSecrets,
			BaseURLOverride: baseURL,
		})
		if err != nil {
			fmt.Fprintf(stderr, "error: parse --trace-b: %v\n", err)
			return 2
		}
		if !strictSecrets && len(parsedB.TripwireHits) > 0 {
			fmt.Fprintf(stderr, "warning: detected %d redacted secret pattern(s) in trace-b (re-run with --strict to enforce exit 2)\n", len(parsedB.TripwireHits))
		}
		if len(parsedB.Records) == 0 {
			fmt.Fprintln(stderr, "error: --trace-b was provided but contains 0 eligible 2xx JSON records")
			return 2
		}
		traceBRecs = parsedB.Records
	}

	sourceActor := parsedA.Records[0].Actor
	hasTraceB := len(traceBRecs) > 0
	if err := cfg.ValidateRuntime(config.RuntimeOptions{
		HasTraceB:           hasTraceB,
		AllowMutations:      allowMutations,
		AllowUnverifiedAuth: allowUnverifiedAuth,
		SourceActor:         sourceActor,
		BaseURLOverride:     baseURL,
		EnvLookup:           os.LookupEnv,
	}); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	if workers == 0 {
		if profile == "nightly-deep" {
			workers = 4
		} else {
			workers = 8
		}
	}
	if budget == 0 {
		if profile == "nightly-deep" {
			budget = 900 * time.Second
		} else {
			budget = 90 * time.Second
		}
	}

	res := executor.Run(ctx, executor.Options{
		Config:              cfg,
		Baseline:            baseline,
		TraceA:              parsedA.Records,
		TraceB:              traceBRecs,
		BaseURLOverride:     baseURL,
		SourceActor:         sourceActor,
		Profile:             profile,
		Workers:             workers,
		Budget:              budget,
		AsyncWait:           asyncWait,
		AllowUnverifiedAuth: allowUnverifiedAuth,
		AllowMutations:      allowMutations,
		InsecureTLS:         insecureTLS,
		EnvLookup:           os.LookupEnv,
	})

	effectiveBaseURL := strings.TrimSpace(baseURL)
	if effectiveBaseURL == "" {
		effectiveBaseURL = cfg.Target.BaseURL
	}
	mode := "read-only"
	if allowMutations {
		mode = "experimental-mutations"
	}
	repOpts := report.Options{
		Profile:          profile,
		Mode:             mode,
		ToolVersion:      Version,
		BaseURL:          effectiveBaseURL,
		ConfigPath:       cfgPath,
		SARIFMinSeverity: sarifMinSeverity,
		Config:           cfg,
	}

	var rendered bytes.Buffer
	switch format {
	case "json":
		err = report.RenderJSON(&rendered, res, repOpts)
	case "sarif":
		err = report.RenderSARIF(&rendered, res, repOpts)
	default:
		err = report.RenderTerminal(&rendered, res, repOpts)
	}
	if err != nil {
		fmt.Fprintf(stderr, "error rendering report: %v\n", err)
		return 2
	}

	if strings.TrimSpace(outPath) != "" {
		if err := os.WriteFile(outPath, rendered.Bytes(), 0o600); err != nil {
			fmt.Fprintf(stderr, "error writing report %q: %v\n", outPath, err)
			return 2
		}
	} else if _, err := stdout.Write(rendered.Bytes()); err != nil {
		fmt.Fprintf(stderr, "error writing stdout: %v\n", err)
		return 2
	}

	return res.ExitCode
}
