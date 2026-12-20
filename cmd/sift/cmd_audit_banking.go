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

	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner/bankdlp"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner/graphql"
)

// runAuditBankingSuite returns the stage's findings and whether it ran.
func runAuditBankingSuite(ctx context.Context, target string, client *http.Client) ([]certificate.Finding, bool) {
	var out []certificate.Finding
	ran := false

	if rep, err := graphql.Scan(ctx, graphql.Config{Endpoint: target, Client: client}); err == nil && rep.Reachable {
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

	if req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil); err == nil {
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
				fmt.Fprintf(os.Stderr, "          DLP: %d match(es) in the target response\n", len(rep.Matches))
			}
		}
	}
	return out, ran
}
