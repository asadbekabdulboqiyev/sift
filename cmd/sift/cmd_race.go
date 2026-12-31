package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/gate"
	"github.com/asadbekabdulboqiyev/sift/internal/race"
)

type raceHeaderFlags []string

func (h *raceHeaderFlags) String() string { return strings.Join(*h, ", ") }
func (h *raceHeaderFlags) Set(v string) error {
	*h = append(*h, v)
	return nil
}

func cmdRace() {
	fs := flag.NewFlagSet("race", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	url := fs.String("url", "", "Target URL (required)")
	method := fs.String("method", "POST", "HTTP method")
	var headers raceHeaderFlags
	fs.Var(&headers, "header", "Request header 'Name: Value' (repeatable)")
	data := fs.String("data", "", "Request body (string, or @file)")
	dataFile := fs.String("data-file", "", "Read request body from file")
	yamlFile := fs.String("yaml", "", "Read multi-field YAML payload body from file (sets Content-Type: application/yaml unless overridden)")
	streams := fs.Int("streams", 20, "Concurrent HTTP/2 streams (max 50)")
	timeout := fs.Int("timeout", 15, "Timeout in seconds")
	yes := fs.Bool("yes", false, "Confirm you are authorized to test this target")
	acceptTerms := fs.Bool("accept-terms", false, "Alias for --yes")
	jsonOut := fs.String("json", "", "Write JSON report to file")
	sarifOut := fs.String("sarif", "", "Write SARIF 2.1.0 report to file")
	certOut := fs.String("cert", "", "Write ss-cert race attestation envelope (JSON) to file")
	insecure := fs.Bool("insecure", false, "Skip TLS certificate verification (lab targets)")

	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, `Usage: sift race --url <target> [flags]

HTTP/2 single-packet last-byte race engine (TOCTOU/double-spend detector).

Flags:`)
		fs.SetOutput(os.Stderr)
		fs.PrintDefaults()
		fmt.Fprintln(os.Stderr, `
Examples:
  sift race --url http://127.0.0.1:8080/redeem --method POST --data '{"coupon":"A"}' --streams 20
  sift race --url https://api.example.com/transfer --method POST --header 'Authorization: Bearer ...' --data @body.json --streams 20 --yes`)
	}

	args := os.Args[2:]
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			fs.Usage()
			return
		}
		fatal(fmt.Errorf("race: %w", err))
	}
	if strings.TrimSpace(*url) == "" {
		fs.Usage()
		fatal(fmt.Errorf("race: --url is required"))
	}

	body := []byte(*data)
	if strings.TrimSpace(*dataFile) != "" {
		b, err := os.ReadFile(*dataFile)
		if err != nil {
			fatal(fmt.Errorf("race: read --data-file: %w", err))
		}
		body = b
	}
	if strings.HasPrefix(strings.TrimSpace(*data), "@") && *dataFile == "" {
		b, err := os.ReadFile(strings.TrimPrefix(strings.TrimSpace(*data), "@"))
		if err != nil {
			fatal(fmt.Errorf("race: read @data file: %w", err))
		}
		body = b
	}
	if strings.TrimSpace(*yamlFile) != "" {
		b, err := os.ReadFile(*yamlFile)
		if err != nil {
			fatal(fmt.Errorf("race: read --yaml: %w", err))
		}
		body = b
		// default content-type for yaml payloads unless caller set one
		hasCT := false
		for _, h := range headers {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(h)), "content-type:") {
				hasCT = true
				break
			}
		}
		if !hasCT {
			headers = append(headers, "Content-Type: application/yaml")
		}
	}

	// Gate.
	targetURL := strings.TrimSpace(*url)
	class, allowed, rule, err := evaluateRaceGate(targetURL)
	if err != nil {
		fatal(err)
	}
	if !allowed {
		exitProcess(3)
	}
	operatorAuthorized := !needsRaceConfirmation(class, rule)
	// External targets require explicit operator confirmation.
	if needsRaceConfirmation(class, rule) {
		confirmed := *yes || *acceptTerms || os.Getenv("SIFT_ACCEPT_TERMS") == "1"
		if !confirmed {
			confirmed = promptRaceConfirm(targetURL)
		}
		if !confirmed {
			fmt.Fprintln(os.Stderr, "race: aborted (operator authorization not confirmed)")
			exitProcess(3)
		}
		operatorAuthorized = true
		fmt.Fprintln(os.Stderr, "authorization: operator confirmed (operator_authorized=true)")
	}

	cfg := race.Config{
		URL:      targetURL,
		Method:   *method,
		Headers:  []string(headers),
		Body:     body,
		Streams:  *streams,
		Timeout:  time.Duration(*timeout) * time.Second,
		Insecure: *insecure,
	}
	fmt.Fprintf(os.Stderr, "sift race: target=%s method=%s streams=%d\n", cfg.URL, strings.ToUpper(cfg.Method), cfg.Streams)
	res, err := race.Run(context.Background(), cfg)
	if err != nil {
		fatal(err)
	}

	printRaceResult(res)

	if strings.TrimSpace(*jsonOut) != "" {
		b, _ := json.MarshalIndent(res, "", "  ")
		if err := os.WriteFile(*jsonOut, b, 0o600); err != nil {
			fatal(fmt.Errorf("race: write json: %w", err))
		}
		fmt.Println("JSON report:", *jsonOut)
	}
	if strings.TrimSpace(*sarifOut) != "" {
		if err := writeRaceSARIF(*sarifOut, res); err != nil {
			fatal(fmt.Errorf("race: write sarif: %w", err))
		}
		fmt.Println("SARIF report:", *sarifOut)
	}
	if strings.TrimSpace(*certOut) != "" {
		env := map[string]any{
			"format": "ss-cert-race/v1",
			"tool": "Sift",
			"tool_version": buildVersion,
			"operator_authorized": operatorAuthorized,
			"target": res.Target,
			"result": res,
		}
		b, _ := json.MarshalIndent(env, "", "  ")
		if err := os.WriteFile(*certOut, append(b, '\n'), 0o600); err != nil {
			fatal(fmt.Errorf("race: write cert envelope: %w", err))
		}
		fmt.Println("Attestation envelope:", *certOut)
	}

	// Exit code: confirmed race is a finding.
	if res.Confidence == "CONFIRMED_RACE" {
		exitProcess(2)
	}
}

func evaluateRaceGate(targetURL string) (authz.Class, bool, string, error) {
	pol, err := authz.LoadPolicyOrDefault(authz.DefaultPolicyPath())
	if err != nil {
		return authz.ClassPublic, false, "", err
	}
	if env := os.Getenv("SIFT_ALLOW"); env != "" {
		if err := pol.AddEnvRules(env); err != nil {
			return authz.ClassPublic, false, "", err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tgt, err := authz.Classify(ctx, targetURL, nil)
	if err != nil {
		return authz.ClassPublic, false, "", err
	}
	class := tgt.Class()
	ips := make([]string, 0, len(tgt.IPs))
	for _, ip := range tgt.IPs { ips = append(ips, ip.String()) }

	var d authz.Decision
	switch {
	case class == authz.ClassMetadata:
		d = authz.Decision{Class: class, Reason: "refusing to send traffic to cloud instance metadata — credential-theft path"}
	case class == authz.ClassCGNAT || class == authz.ClassLinkLocal || class == authz.ClassMulticast || class == authz.ClassReserved:
		d = authz.Decision{Class: class, Reason: fmt.Sprintf("refusing to send traffic to %s target (%s)", class, tgt.Host)}
	case class == authz.ClassLoopback || class == authz.ClassPrivate:
		d = authz.Decision{Allowed: true, Class: class, Rule: "local-free", Reason: "localhost/private target is free"}
	default:
		d = authz.Decision{Allowed: true, Class: class, Rule: "operator-confirmation", Reason: "external target allowed; operator must confirm authorization"}
	}

	_ = ips
	if d.Allowed {
		if d.Rule != "" {
			fmt.Fprintf(os.Stderr, "authorization: ok (class=%s, rule=%s)\n", class, d.Rule)
		} else {
			fmt.Fprintf(os.Stderr, "authorization: ok (class=%s)\n", class)
		}
		return class, true, d.Rule, nil
	}
	gate.PrintDenial([]string{targetURL}, gate.Outcome{Allowed: false, Class: class.String(), ClassValue: class, Rule: d.Rule, Reason: d.Reason, Targets: []string{targetURL}}, gate.Hooks{})
	return class, false, d.Rule, nil
}

func needsRaceConfirmation(class authz.Class, rule string) bool {
	if class == authz.ClassLoopback || class == authz.ClassPrivate {
		return false
	}
	return rule == "operator-confirmation"
}

func promptRaceConfirm(target string) bool {
	fmt.Fprintf(os.Stderr, "Operator authorization required for external target: %s\n", target)
	fmt.Fprint(os.Stderr, "Confirm you have authorization to test this target [y/N]: ")
	r := bufio.NewReader(os.Stdin)
	line, _ := r.ReadString('\n')
	line = strings.TrimSpace(strings.ToLower(line))
	return line == "y" || line == "yes"
}

func printRaceResult(res *race.Result) {
	fmt.Println()
	fmt.Println("Sift Race Result")
	fmt.Printf("  target:     %s\n", res.Target)
	fmt.Printf("  protocol:   %s\n", res.Protocol)
	fmt.Printf("  streams:    %d\n", res.Streams)
	fmt.Printf("  spread:     %d µs\n", res.MicrosecondSpread)
	fmt.Printf("  success:    %d\n", res.SuccessCount)
	fmt.Printf("  failure:    %d\n", res.FailureCount)
	fmt.Printf("  confidence: %s\n", res.Confidence)
	fmt.Printf("  verdict:    %s\n", res.Verdict)
	fmt.Println("  status counts:")
	for k, v := range res.StatusCounts {
		fmt.Printf("    %s: %d\n", k, v)
	}
	for _, n := range res.Notes {
		fmt.Printf("  note: %s\n", n)
	}
}

func writeRaceSARIF(path string, res *race.Result) error {
	level := "note"
	if res.Confidence == "CONFIRMED_RACE" {
		level = "error"
	} else if res.Confidence == "LIKELY_CONTENTION" {
		level = "warning"
	}
	ruleID := "sift/race-condition"
	msg := res.Verdict
	sarif := map[string]any{
		"version": "2.1.0",
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"runs": []any{
			map[string]any{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":    "Sift",
						"version": buildVersion,
						"rules": []any{
							map[string]any{
								"id":   ruleID,
								"name": "RaceCondition",
								"shortDescription": map[string]any{"text": "HTTP/2 last-byte race condition / TOCTOU probe"},
							},
						},
					},
				},
				"results": []any{
					map[string]any{
						"ruleId":  ruleID,
						"level":   level,
						"message": map[string]any{"text": msg},
						"locations": []any{
							map[string]any{
								"physicalLocation": map[string]any{
									"artifactLocation": map[string]any{"uri": res.Target},
								},
							},
						},
						"properties": map[string]any{
							"confidence":         res.Confidence,
							"microsecondSpread":  res.MicrosecondSpread,
							"successCount":       res.SuccessCount,
							"failureCount":       res.FailureCount,
							"protocol":           res.Protocol,
							"streams":            res.Streams,
						},
					},
				},
			},
		},
	}
	b, err := json.MarshalIndent(sarif, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}
