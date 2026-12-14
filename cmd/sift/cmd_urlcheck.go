package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/urlcheck"
)

func cmdURLCheck() {
	jsonOut := false
	offline := false
	timeout := 8 * time.Second
	var pos []string
	args := os.Args[2:]
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--json":
			jsonOut = true
		case a == "--offline":
			offline = true
		case a == "--timeout" && i+1 < len(args):
			i++
			d, err := time.ParseDuration(args[i])
			if err != nil {
				fmt.Fprintln(os.Stderr, "invalid --timeout:", err)
				exitProcess(1)
			}
			timeout = d
		case strings.HasPrefix(a, "--timeout="):
			d, err := time.ParseDuration(strings.TrimPrefix(a, "--timeout="))
			if err != nil {
				fmt.Fprintln(os.Stderr, "invalid --timeout:", err)
				exitProcess(1)
			}
			timeout = d
		case a == "-h" || a == "--help":
			urlcheckUsage()
			return
		case strings.HasPrefix(a, "-"):
			fmt.Fprintln(os.Stderr, "unknown flag:", a)
			urlcheckUsage()
			exitProcess(1)
		default:
			pos = append(pos, a)
		}
	}
	if len(pos) != 1 {
		urlcheckUsage()
		exitProcess(1)
	}
	raw := strings.TrimSpace(pos[0])
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	res := urlcheck.CheckWithOptions(ctx, raw, urlcheck.Options{Offline: offline})
	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else {
		fmt.Printf("URL Safety Check\n")
		fmt.Printf("Verdict: %s (%s, score %d/100)\n", res.Verdict, res.RiskLevel, res.RiskScore)
		fmt.Printf("URL: %s\n", res.NormalizedURL)
		if res.FinalURL != "" && res.FinalURL != res.NormalizedURL {
			fmt.Printf("Final URL: %s\n", res.FinalURL)
		}
		fmt.Println()
		fmt.Println(res.Summary)
		fmt.Println("Simple:", res.SimpleSummary)
		if len(res.Signals) > 0 {
			fmt.Println("\nWarning signals:")
			for _, s := range res.Signals {
				fmt.Println("- " + s)
			}
		}
		fmt.Println("\nChecks:")
		for _, c := range res.Checks {
			fmt.Printf("- [%s] %s: %s\n", strings.ToUpper(c.Status), c.Name, c.Detail)
		}
		if len(res.Recommendations) > 0 {
			fmt.Println("\nRecommendations:")
			for _, r := range res.Recommendations {
				fmt.Println("- " + r)
			}
		}
		fmt.Println("\nWhat to do now:")
		switch res.Verdict {
		case "RISKY", "INVALID":
			fmt.Println("- Do not enter password, code, or card details. Open the official website manually.")
		case "CAUTION":
			fmt.Println("- Check the domain spelling and sender before trusting it.")
		default:
			fmt.Println("- No strong phishing signs found. For important accounts, open the site manually.")
		}
	}
	if res.Verdict == "RISKY" || res.Verdict == "INVALID" {
		exitProcess(1)
	}
}

func urlcheckUsage() {
	fmt.Fprintln(os.Stderr, "Usage: sift urlcheck <url> [--json] [--offline] [--timeout 8s]")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Checks a URL for common phishing/safety signals.")
	fmt.Fprintln(os.Stderr, "By default it also resolves DNS, looks up the domain age (RDAP) and fetches")
	fmt.Fprintln(os.Stderr, "the URL once; --offline runs the string heuristics only, touching no network.")
	fmt.Fprintln(os.Stderr, "Exit code: 0 = SAFE/CAUTION, 1 = RISKY/INVALID/error.")
}
