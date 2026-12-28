package main

// cmd_audit_banking.go - the banking-suite stage of `sift audit <url>`.
//
// It runs the GraphQL attack engine against the target and scans the target's
// own response with the DLP engine. Both are read-only and bounded; the DLP
// finding carries only the masked display form, never the digits.

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
	"github.com/asadbekabdulboqiyev/sift/internal/pentest"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner/bankdlp"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner/graphql"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner/wssec"
)

// runAuditBankingSuite returns the stage's findings and whether it ran.
func runAuditBankingSuite(ctx context.Context, target string, client *http.Client) ([]certificate.Finding, bool) {
	var out []certificate.Finding
	ran := false

	// Autonomous surface discovery first: the well-known documents name the
	// real API routes, which feed the GraphQL scan, the DLP scan and the
	// cookie/SSRF findings below. Same-host and bounded by construction.
	surface := pentest.DiscoverSurface(ctx, pentest.SurfaceConfig{BaseURL: target, Client: client, Timeout: 5 * time.Second})
	if !surface.Empty() {
		ran = true
		fmt.Fprintf(os.Stderr, "          Surface discovery: %d endpoint(s), %d cookie issue(s), %d SSRF probe(s)\n",
			len(surface.Endpoints), len(surface.Cookies), len(surface.SSRF))
	}
	gqlEndpoint := target
	for _, ep := range surface.Endpoints {
		if strings.Contains(strings.ToLower(ep), "graphql") {
			gqlEndpoint = strings.TrimRight(target, "/") + ep
			break
		}
	}

	if rep, err := graphql.Scan(ctx, graphql.Config{Endpoint: gqlEndpoint, Client: client}); err == nil && rep.Reachable {
		ran = true
		for _, f := range rep.Findings {
			out = append(out, certificate.Finding{
				ID:          "GQL-" + strings.ToUpper(strings.ReplaceAll(f.Kind, "-", "_")),
				Severity:    normalizeSeverity(f.Severity),
				Title:       f.Title,
				Evidence:    f.Evidence,
				CWE:         f.CWE,
				Confidence:  "high",
				Remediation: f.Remediation,
			})
		}
	} else if err != nil {
		fmt.Fprintf(os.Stderr, "          GraphQL stage skipped: %v\n", err)
	}

	// DLP: the target response plus up to three discovered endpoints.
	dlpTargets := []string{target}
	for i, ep := range surface.Endpoints {
		if i >= 3 {
			break
		}
		dlpTargets = append(dlpTargets, strings.TrimRight(target, "/")+ep)
	}
	for _, dlpTarget := range dlpTargets {
		if req, err := http.NewRequestWithContext(ctx, http.MethodGet, dlpTarget, nil); err == nil {
			if resp, err := client.Do(req); err == nil {
				body, _ := io.ReadAll(io.LimitReader(resp.Body, bankdlp.MaxScanBytes))
				_ = resp.Body.Close()
				rep := bankdlp.Scan(body)
				ran = true
				for _, m := range rep.Matches {
					sev := "high"
					if m.Kind == bankdlp.KindIBAN {
						sev = "medium"
					}
					out = append(out, certificate.Finding{
						ID:          "DLP-" + strings.ToUpper(string(m.Kind)),
						Severity:    sev,
						Title:       "Sensitive banking data exposed in a response: " + string(m.Kind),
						Evidence:    "matched " + m.Masked + " (" + strings.Join(m.Compliance, ", ") + "); the value was redacted before reporting",
						CWE:         "CWE-200",
						Confidence:  "high",
						Remediation: "mask or remove cardholder and national-PII fields from API responses and logs",
					})
				}
				if len(rep.Matches) > 0 {
					fmt.Fprintf(os.Stderr, "          DLP: %d match(es) in %s\n", len(rep.Matches), dlpTarget)
				}
			}
		}
	}
	if wsURL, werr := wsTarget(target); werr == nil {
		if rep, werr := wssec.Scan(ctx, wssec.Config{TargetURL: wsURL, Client: client, Timeout: 5 * time.Second}); werr == nil {
			ran = true
			for _, f := range rep.Findings {
				out = append(out, certificate.Finding{
					ID:          "WS-" + strings.ToUpper(strings.ReplaceAll(f.ID, "-", "_")),
					Severity:    normalizeSeverity(f.Severity),
					Title:       f.Title,
					Evidence:    f.Evidence,
					CWE:         f.CWE,
					Confidence:  "high",
					Remediation: "bind the WebSocket handshake to the authenticated session (Origin allow-list plus a CSRF/token check), authorize every frame server-side, validate and bound frame payloads",
				})
			}
		}
	}
	// Cookie hygiene and SSRF reflection from the discovery traffic.
	for _, ck := range surface.Cookies {
		out = append(out, certificate.Finding{
			ID:          "SURFACE-COOKIE-" + strings.ToUpper(ck.Name),
			Severity:    "medium",
			Title:       "Session cookie missing security flags: " + ck.Name,
			Evidence:    "Set-Cookie at " + ck.URL + " omits " + strings.Join(ck.Missing, ", "),
			CWE:         "CWE-1004",
			Confidence:  "high",
			Remediation: "set Secure; HttpOnly; SameSite=Strict (or Lax) on every session cookie",
		})
	}
	for _, pr := range surface.SSRF {
		if !pr.Reflected {
			continue
		}
		out = append(out, certificate.Finding{
			ID:          "SURFACE-SSRF-" + strings.ToUpper(pr.Parameter),
			Severity:    "high",
			Title:       "URL-bearing parameter reflected (possible SSRF): " + pr.Parameter,
			Evidence:    pr.URL + "? " + pr.Parameter + " reflected the non-routable canary (HTTP " + fmt.Sprint(pr.Status) + ")",
			CWE:         "CWE-918",
			Confidence:  "medium",
			Remediation: "resolve and allowlist the destination host; never fetch a client-supplied URL directly",
		})
	}
	return out, ran
}
