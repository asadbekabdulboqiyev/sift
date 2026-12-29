package main

import (
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/cliux"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner"
	"github.com/asadbekabdulboqiyev/sift/internal/shared"
)

// cmd_crawl.go implements `Sift crawl`: the CLI face of the dashboard's
// POST /api/crawl/scan. It is a breadth-first site spider that discovers links
// and forms, and reports every endpoint it finds.
//
// Crawl is information gathering (OpScan): a named reference is not required, but
// the gate still refuses anything off the scope allowlist (default: the named
// host). Offsite links are never followed unless --offsite is given, and every
// hop is routed through the Guard via guardRoundTripper — redirect hops stay on
// the original host (crawlerRedirectGuard).
func cmdCrawl() {
	var (
		target      string
		depth       int
		pages       int
		concurrency int
		offsite     bool
		timeout     int
	)
	sf := &scanFlags{}

	fs := flag.NewFlagSet("crawl", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	fs.StringVar(&target, "target", "", "target URL (required), e.g. https://example.com")
	fs.IntVar(&depth, "depth", 3, "maximum link depth to follow")
	fs.IntVar(&pages, "pages", 100, "maximum pages to fetch")
	fs.IntVar(&concurrency, "concurrency", 5, "parallel fetches")
	fs.BoolVar(&offsite, "offsite", false, "follow links off the target host (may leave scope)")
	fs.IntVar(&timeout, "timeout", 10, "per-request timeout in seconds")
	addScanGateFlags(fs, sf)

	cliux.Parse(fs, os.Args[2:], func() { printCrawlHelp(fs) }, cliux.Options{
		Command: "crawl",
		FlagSet: fs,
		Examples: []string{
			"Sift crawl --target https://example.com --depth 3",
		},
	})

	if strings.TrimSpace(target) == "" {
		scanUsageExit(sf, fmt.Errorf("--target is required\n\nExample: Sift crawl --target https://example.com"))
	}
	parsed, err := validateScanTarget(target)
	if err != nil {
		scanUsageExit(sf, err)
	}

	// Zero or negative means "use the default", matching the dashboard's
	// convention. The CLI does NOT apply the web-only upper caps (depth 10,
	// pages 1000, concurrency 20): an operator is not a browser click.
	if depth < 1 {
		depth = 3
	}
	if pages < 1 {
		pages = 100
	}
	if concurrency < 1 {
		concurrency = 5
	}
	if timeout < 1 {
		timeout = 10
	}

	// Authorization gate: crawl is an OpScan operation. The decision is
	// recorded before the first page is fetched.
	authzOut := enforceAuthz(authz.OpScan, []string{parsed.String()}, os.Args, sf.gate)

	scanWarning("crawl")
	announceScanScope("crawl", parsed, sf)

	timeoutDur := time.Duration(timeout) * time.Second
	gate, err := buildScanGuard(parsed, sf, false, timeoutDur, authzOut.ClassValue)
	if err != nil {
		scanUsageExit(sf, err)
	}

	crawler := scanner.NewCrawler(parsed.String(), scanner.CrawlOptions{
		MaxDepth:     depth,
		MaxPages:     pages,
		Timeout:      timeoutDur,
		AllowOffsite: offsite,
		UserAgent:    "Sift-crawler/1.0",
		Concurrency:  concurrency,
	})
	crawler.Client = &http.Client{
		Timeout:   timeoutDur,
		Transport: &guardRoundTripper{g: gate}, // every hop passes through the safety gate
	}
	result := crawler.Crawl()
	st := gate.Stats()
	printScanGateStats(st)

	if err := emitScanJSON(result, sf); err != nil {
		scanRuntimeExit(sf, err)
	}
	if sf.jsonOut {
		return
	}

	fmt.Printf("crawl: %s\n", parsed.String())
	fmt.Printf("  pages:     %d\n", result.Pages)
	fmt.Printf("  endpoints: %d\n", len(result.Endpoints))
	fmt.Printf("  offsite:   %v\n", offsite)
	fmt.Printf("  scope:     %s\n", scanScopeLabel(parsed, sf))
	if note := scanGateNote(st); note != "" {
		fmt.Printf("  note:      %s\n", note)
	}
	for _, ep := range result.Endpoints {
		fmt.Printf("  - %s %s", ep.Method, shared.LogSafe(ep.URL))
		if len(ep.Params) > 0 {
			fmt.Printf(" (%s)", strings.Join(ep.Params, ", "))
		}
		if ep.Status > 0 {
			fmt.Printf(" [%d]", ep.Status)
		}
		if ep.Hidden {
			fmt.Print(" [hidden]")
		}
		fmt.Println()
	}
	if len(result.Endpoints) == 0 {
		fmt.Println("  no endpoints discovered")
	}
}

// printCrawlHelp renders `Sift crawl --help`.
func printCrawlHelp(fs *flag.FlagSet) {
	w := os.Stderr
	_, _ = fmt.Fprintf(w, "\n Sift crawl — site spider (endpoint discovery)\n\n")
	_, _ = fmt.Fprintf(w, " USAGE\n")
	_, _ = fmt.Fprintf(w, "   Sift crawl --target https://example.com [flags]\n\n")
	_, _ = fmt.Fprintf(w, " Breadth-first crawl that discovers links and forms and reports every\n")
	_, _ = fmt.Fprintf(w, " endpoint found. Information gathering (scope-enforced, not intrusive):\n")
	_, _ = fmt.Fprintf(w, " offsite links are never followed unless --offsite is given, and every\n")
	_, _ = fmt.Fprintf(w, " request passes through the probe gate.\n\n")
	_, _ = fmt.Fprintf(w, "═══════════════════════════════════════════════════════════════════\n")
	_, _ = fmt.Fprintf(w, " FLAGS\n")
	_, _ = fmt.Fprintf(w, "═══════════════════════════════════════════════════════════════════\n")
	cliux.PrintFlagList(w, fs)
	_, _ = fmt.Fprintf(w, "\n═══════════════════════════════════════════════════════════════════\n")
	_, _ = fmt.Fprintf(w, " EXAMPLES\n")
	_, _ = fmt.Fprintf(w, "═══════════════════════════════════════════════════════════════════\n")
	for _, e := range []string{
		"# Crawl a site three levels deep",
		"Sift crawl --target https://example.com --depth 3 --pages 200",
		"",
		"# Never leave the target host (the default)",
		"Sift crawl --target https://example.com",
		"",
		"# Machine-readable output (the endpoint list)",
		"Sift crawl --target https://example.com --json --output-json crawl.json",
	} {
		_, _ = fmt.Fprintf(w, "\n   %s\n", e)
	}
	_, _ = fmt.Fprintf(w, "\n")
}
