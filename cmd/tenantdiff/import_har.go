// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/TheZen46/tenantdiff/internal/har"
)

type stringListFlag []string

func (s *stringListFlag) String() string { return strings.Join(*s, ",") }
func (s *stringListFlag) Set(val string) error {
	for _, part := range strings.Split(val, ",") {
		if t := strings.TrimSpace(part); t != "" {
			*s = append(*s, t)
		}
	}
	return nil
}

func runImportHAR(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("import-har", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var inPath, outPath, actor, actorHeader, actorHostMapRaw string
	var targetHosts stringListFlag
	var includeNon2xx, summaryJSON bool
	fs.StringVar(&inPath, "in", "", "Input HAR 1.2 file path (required)")
	fs.StringVar(&outPath, "out", "", "Output trace.jsonl file path (required)")
	fs.StringVar(&actor, "actor", "", "Default logical actor ID when header/host map do not match")
	fs.StringVar(&actorHeader, "actor-header", har.DefaultActorHeader, "HTTP request header identifying actor")
	fs.StringVar(&actorHostMapRaw, "actor-host-map", "", "Comma-separated host=actor mappings (e.g. acme.local=tenant_a,globex.local=tenant_b)")
	fs.Var(&targetHosts, "target-host", "Allowed target host or wildcard (comma-separated or repeatable)")
	fs.Var(&targetHosts, "include-host", "Alias for --target-host")
	fs.BoolVar(&includeNon2xx, "include-non2xx", false, "Include non-2xx exchanges in trace output")
	fs.BoolVar(&summaryJSON, "summary-json", false, "Print conversion summary as JSON to stdout")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(inPath) == "" || strings.TrimSpace(outPath) == "" {
		fmt.Fprintln(stderr, "error: --in and --out are required")
		return 2
	}
	hostMap, err := parseActorHostMap(actorHostMapRaw)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	sum, err := har.ConvertFile(inPath, outPath, har.ConvertOptions{
		DefaultActor:  actor,
		ActorHeader:   actorHeader,
		ActorHostMap:  hostMap,
		TargetHosts:   targetHosts,
		IncludeNon2xx: includeNon2xx,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	if summaryJSON {
		b, _ := json.Marshal(sum)
		fmt.Fprintln(stdout, string(b))
	} else {
		fmt.Fprintf(stderr, "tenantdiff import-har: total=%d written=%d skipped_static=%d skipped_external_host=%d skipped_binary=%d skipped_non_json=%d skipped_non2xx=%d skipped_method=%d skipped_no_actor=%d truncated=%d redacted_secrets=%d\n",
			sum.TotalEntries, sum.Written, sum.SkippedStatic, sum.SkippedExternalHost, sum.SkippedBinary,
			sum.SkippedNonJSON, sum.SkippedNon2xx, sum.SkippedMethod, sum.SkippedNoActor, sum.Truncated, sum.RedactedSecrets)
	}
	return 0
}

func parseActorHostMap(raw string) (map[string]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	out := make(map[string]string)
	for _, item := range strings.Split(trimmed, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		eq := strings.IndexByte(item, '=')
		if eq <= 0 || eq == len(item)-1 {
			return nil, fmt.Errorf("invalid --actor-host-map entry %q (expected host=actor)", item)
		}
		host := strings.ToLower(strings.TrimSpace(item[:eq]))
		actor := strings.TrimSpace(item[eq+1:])
		out[host] = actor
	}
	return out, nil
}
