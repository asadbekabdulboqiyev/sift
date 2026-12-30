package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
	"github.com/asadbekabdulboqiyev/sift/internal/remediate"
)

type demoOptions struct {
	Out string
}

func cmdDemo() {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	out := fs.String("out", "sift-demo-cert.json", "output path for sealed ss-cert JSON")
	if err := fs.Parse(os.Args[2:]); err != nil {
		if err == flag.ErrHelp {
			printDemoHelp(fs)
			return
		}
		fatal(fmt.Errorf("demo: %w", err))
	}
	if strings.TrimSpace(*out) == "" {
		fatal(fmt.Errorf("demo: --out must not be empty"))
	}
	if err := runDemo(demoOptions{Out: *out}); err != nil {
		fatal(err)
	}
}

func printDemoHelp(fs *flag.FlagSet) {
	out := os.Stdout
	_, _ = fmt.Fprintln(out)
	_, _ = fmt.Fprintln(out, "Usage:")
	_, _ = fmt.Fprintln(out, "  sift demo [flags]")
	_, _ = fmt.Fprintln(out)
	_, _ = fmt.Fprintln(out, "Description:")
	_, _ = fmt.Fprintln(out, "  Run an offline local demo: ephemeral target, 3-second load test, security checks,")
	_, _ = fmt.Fprintln(out, "  remediation snippets, and a sealed ss-cert artifact. No internet required.")
	_, _ = fmt.Fprintln(out)
	_, _ = fmt.Fprintln(out, "Flags:")
	_, _ = fmt.Fprintln(out, "  --out string   Output path for sealed ss-cert JSON (default \"sift-demo-cert.json\")")
	_, _ = fmt.Fprintln(out)
}

type demoStats struct {
	Total      int
	Errors     int
	Status2xx  int
	Latencies  []time.Duration
	StartedAt  time.Time
	FinishedAt time.Time
}

func (s demoStats) p95() time.Duration {
	if len(s.Latencies) == 0 {
		return 0
	}
	cp := append([]time.Duration(nil), s.Latencies...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	idx := int(float64(len(cp))*0.95) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return cp[idx]
}
func (s demoStats) avg() time.Duration {
	if len(s.Latencies) == 0 {
		return 0
	}
	var sum time.Duration
	for _, d := range s.Latencies {
		sum += d
	}
	return sum / time.Duration(len(s.Latencies))
}
func (s demoStats) rps() float64 {
	d := s.FinishedAt.Sub(s.StartedAt).Seconds()
	if d <= 0 {
		return 0
	}
	return float64(s.Total) / d
}

func runDemo(opts demoOptions) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(15 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"service":"sift-demo"}`))
	})
	mux.HandleFunc("/api/users", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(20 * time.Millisecond)
		// Intentionally missing security headers.
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if id == "" {
			id = "1"
		}
		// Keep demo deterministic and safe for static analysis.
		safeID := make([]rune, 0, len(id))
		for _, c := range id {
			if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' || c == '_' {
				safeID = append(safeID, c)
			}
		}
		if len(safeID) == 0 {
			safeID = []rune("1")
		}
		if len(safeID) > 16 {
			safeID = safeID[:16]
		}
		id = string(safeID)
		w.Header().Set("Content-Type", "application/json")
		// Simulated BOLA/IDOR surface: any requested id is returned without ownership check.
		resp := map[string]string{"id": id, "name": "Demo User " + id, "email": "user" + id + "@example.local", "role": "member"}
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(25 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"token":"demo-token","status":"ok"}`))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(10 * time.Millisecond)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><body><h1>Sift Demo</h1></body></html>`))
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("demo: start local target: %w", err)
	}
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 2 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		_ = ln.Close()
	}()

	base := "http://" + ln.Addr().String()
	fmt.Println()
	fmt.Println("Sift demo (offline)")
	fmt.Printf("  Target: %s\n", base)
	fmt.Println("  Mode:   local ephemeral target (no internet)")

	// 1) Fast 3-second load.
	fmt.Println()
	fmt.Println("1) Load test (3s)")
	stats := runDemoLoad(base)
	fmt.Printf("  Requests: %d  |  2xx: %d  |  errors: %d\n", stats.Total, stats.Status2xx, stats.Errors)
	fmt.Printf("  Avg: %s  |  P95: %s  |  RPS: %.1f\n", stats.avg().Round(time.Millisecond), stats.p95().Round(time.Millisecond), stats.rps())

	// 2) Security checks.
	fmt.Println()
	fmt.Println("2) Security checks")
	findings := runDemoSecurityChecks(base)
	if len(findings) == 0 {
		fmt.Println("  No findings.")
	} else {
		for i, f := range findings {
			fmt.Printf("  [%d] %s (%s)\n", i+1, f.Title, strings.ToUpper(f.Severity))
			fmt.Printf("      Endpoint: %s\n", f.Endpoint)
			if strings.TrimSpace(f.Snippet) != "" {
				fmt.Printf("      Fix: %s\n", f.Snippet)
			}
		}
	}

	// 3) Seal ss-cert.
	fmt.Println()
	fmt.Println("3) Sealing ss-cert")
	certPath, certSHA, err := sealDemoCert(opts.Out, base, stats, findings)
	if err != nil {
		return err
	}
	fmt.Printf("  Certificate: %s\n", certPath)
	fmt.Printf("  SHA256: %s\n", certSHA)

	fmt.Println()
	fmt.Println("Demo complete. Cleanup: local target stopped.")
	fmt.Println("Verify: sift verify " + opts.Out)
	fmt.Println("Next:   sift scan -target http://127.0.0.1:8080 --passive --yes")
	fmt.Println("        sift run  -url http://127.0.0.1:8080 -users 20 -duration 30")
	return nil
}

func runDemoLoad(base string) demoStats {
	client := &http.Client{Timeout: 2 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	var mu sync.Mutex
	stats := demoStats{StartedAt: time.Now()}
	workers := 10
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func(worker int) {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				default:
				}
				path := "/api/health"
				if worker%2 == 0 {
					path = "/api/users?id=1"
				}
				start := time.Now()
				req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
				resp, err := client.Do(req)
				lat := time.Since(start)
				mu.Lock()
				stats.Total++
				stats.Latencies = append(stats.Latencies, lat)
				if err != nil {
					stats.Errors++
					mu.Unlock()
					continue
				}
				if resp.StatusCode >= 200 && resp.StatusCode < 300 {
					stats.Status2xx++
				}
				_ = resp.Body.Close()
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	stats.FinishedAt = time.Now()
	return stats
}

type demoFinding struct {
	Title    string
	Severity string
	Endpoint string
	Detail   string
	Snippet  string
}

func runDemoSecurityChecks(base string) []demoFinding {
	client := &http.Client{Timeout: 2 * time.Second}
	var findings []demoFinding

	// Missing security headers check.
	resp, err := client.Get(base + "/api/users?id=1")
	if err == nil {
		headers := resp.Header
		_ = resp.Body.Close()
		required := []string{"Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"}
		var missing []string
		for _, h := range required {
			if strings.TrimSpace(headers.Get(h)) == "" {
				missing = append(missing, h)
			}
		}
		if len(missing) > 0 {
			findings = append(findings, demoFinding{
				Title:    "Missing security headers",
				Severity: "medium",
				Endpoint: "/api/users?id=1",
				Detail:   "Missing: " + strings.Join(missing, ", "),
				Snippet:  remediate.FixSnippet("missing security header"),
			})
		}
	}

	// Simulated BOLA/IDOR: user 1 and user 2 both accessible without auth.
	r1, err1 := client.Get(base + "/api/users?id=1")
	r2, err2 := client.Get(base + "/api/users?id=2")
	if err1 == nil && err2 == nil {
		b1, _ := io.ReadAll(r1.Body)
		b2, _ := io.ReadAll(r2.Body)
		_ = r1.Body.Close()
		_ = r2.Body.Close()
		if r1.StatusCode == 200 && r2.StatusCode == 200 && string(b1) != string(b2) && strings.Contains(string(b2), `"id":"2"`) {
			findings = append(findings, demoFinding{
				Title:    "Potential BOLA/IDOR: object access not ownership-checked",
				Severity: "high",
				Endpoint: "/api/users?id={id}",
				Detail:   "Different user objects were returned without authentication or ownership checks (simulated).",
				Snippet:  remediate.FixSnippet("bola idor ownership"),
			})
		}
	}

	// Basic error leakage surface check (demo endpoint returns clean JSON; report as info if not leaking).
	resp3, err := client.Get(base + "/api/health")
	if err == nil {
		b, _ := io.ReadAll(resp3.Body)
		_ = resp3.Body.Close()
		lower := strings.ToLower(string(b))
		if strings.Contains(lower, "stack trace") || strings.Contains(lower, "exception") {
			findings = append(findings, demoFinding{
				Title:    "Verbose error/stack trace exposure",
				Severity: "medium",
				Endpoint: "/api/health",
				Detail:   "Response appears to contain internal error details.",
				Snippet:  remediate.FixSnippet("stack trace verbose error"),
			})
		}
	}
	return findings
}

func sealDemoCert(outPath, base string, stats demoStats, findings []demoFinding) (string, string, error) {
	kp, err := attest.GenerateKeypair()
	if err != nil {
		return "", "", fmt.Errorf("demo: generate signing key: %w", err)
	}
	counts := certificate.Counts{}
	certFindings := make([]certificate.Finding, 0, len(findings))
	for _, f := range findings {
		switch strings.ToLower(f.Severity) {
		case "critical":
			counts.Critical++
		case "high":
			counts.High++
		case "medium":
			counts.Medium++
		case "low":
			counts.Low++
		default:
			counts.Info++
		}
		certFindings = append(certFindings, certificate.Finding{
			Severity:           strings.ToLower(f.Severity),
			Title:              f.Title,
			URL:                base + f.Endpoint,
			Evidence:           f.Detail,
			RemediationSummary: f.Snippet,
		})
	}
	securityScore := 100 - (counts.Critical*25 + counts.High*15 + counts.Medium*7 + counts.Low*2)
	if securityScore < 0 {
		securityScore = 0
	}
	risk := 100 - securityScore
	grade := certificate.AssuranceGrade(risk)
	started := stats.StartedAt.UTC().Truncate(time.Millisecond)
	ended := stats.FinishedAt.UTC().Truncate(time.Millisecond)
	if !ended.After(started) {
		ended = started.Add(time.Millisecond)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	assessment := certificate.Assessment{
		Tool:        "Sift",
		ToolVersion: buildVersion,
		Target:      base,
		Scope:       "offline demo (local ephemeral target)",
		Started:     started.Format(time.RFC3339Nano),
		Ended:       ended.Format(time.RFC3339Nano),
		Duration:    ended.Sub(started).String(),
		RiskScore:   risk,
		Grade:       grade,
		Verdict:     map[bool]string{true: "PASS (demo)", false: "REVIEW (demo findings detected)"}[counts.Critical == 0 && counts.High == 0],
		Counts:      counts,
		Profile:     "demo",
		Findings:    certFindings,
		Covered:     []string{"load-smoke", "security-headers", "bola-surface"},
		Issuer:      "sift-demo",
		SignedAt:    now.Format(time.RFC3339Nano),
	}
	cert, err := certificate.IssueV4(kp, assessment, "", "sift-demo-offline")
	if err != nil {
		return "", "", fmt.Errorf("demo: seal certificate: %w", err)
	}
	b, err := json.MarshalIndent(cert, "", "  ")
	if err != nil {
		return "", "", fmt.Errorf("demo: marshal certificate: %w", err)
	}
	b = append(b, '\n')
	if err := os.WriteFile(outPath, b, 0o600); err != nil {
		return "", "", fmt.Errorf("demo: write %s: %w", outPath, err)
	}
	sum := sha256.Sum256(b)
	return outPath, hex.EncodeToString(sum[:]), nil
}
