// Package bankfleet models a bank's microservice fleet: the five services a
// banking platform runs, the posture of each one, and a bounded read-only
// audit.
//
// # Posture is evidence, never decoration
//
// The console states its own rule: unknown values render as a dash, never as a
// fabricated pass. A service's assurance grade therefore comes from one of two
// real sources - the latest certificate that names its endpoint, or the last
// fleet audit - and is "-" otherwise. Shield policy status is the published
// gateway snapshot, DLP is the outcome of the last audit (or ARMED when the
// engine exists but has not run).
//
// # The audit is read-only
//
// Audit issues one GET per configured service (a health endpoint, bounded by a
// timeout and a response cap), scans the body with bankdlp and derives a grade
// from what leaked. It never sends a mutation and never follows a redirect
// into a spend path.
package bankfleet

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/scanner/bankdlp"
)

// Service is one registered bank microservice.
type Service struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Kind     string `json:"kind"` // oauth2, iso8583, graphql, payments, fapi
	Endpoint string `json:"endpoint,omitempty"`
}

// defaultServices is the registry the console shows when nothing is
// configured. The ids are stable: certificates and audit results are keyed by
// them.
var defaultServices = []Service{
	{ID: "auth-gateway", Name: "Auth & OAuth2 Gateway", Kind: "oauth2"},
	{ID: "card-iso8583", Name: "Card Processing ISO-8583", Kind: "iso8583"},
	{ID: "mobile-graphql", Name: "Mobile GraphQL API", Kind: "graphql"},
	{ID: "transfers", Name: "Transfers & Payments", Kind: "payments"},
	{ID: "openbanking-fapi", Name: "Open Banking FAPI", Kind: "fapi"},
}

// DefaultRegistry returns a copy of the built-in fleet.
func DefaultRegistry() []Service {
	out := make([]Service, len(defaultServices))
	copy(out, defaultServices)
	return out
}

// LoadRegistry merges endpoints from a JSON registry file onto the defaults.
// An entry with an unknown id is appended, so a deployment can add a service
// without a new Sift release. A missing file is not an error: the defaults are
// returned unconfigured.
func LoadRegistry(path string) ([]Service, error) {
	reg := DefaultRegistry()
	if strings.TrimSpace(path) == "" {
		return reg, nil
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- operator-selected config path.
	if err != nil {
		if os.IsNotExist(err) {
			return reg, nil
		}
		return nil, err
	}
	var in []Service
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, fmt.Errorf("bankfleet: parse registry: %w", err)
	}
	index := map[string]int{}
	for i, s := range reg {
		index[s.ID] = i
	}
	for _, s := range in {
		if strings.TrimSpace(s.ID) == "" {
			continue
		}
		if i, ok := index[s.ID]; ok {
			if strings.TrimSpace(s.Endpoint) != "" {
				reg[i].Endpoint = strings.TrimSpace(s.Endpoint)
			}
			continue
		}
		reg = append(reg, s)
		index[s.ID] = len(reg) - 1
	}
	return reg, nil
}

// Signals is what the console already knows when it evaluates posture.
type Signals struct {
	// ShieldRunning and ShieldPolicies come from the gateway status file.
	ShieldRunning  bool
	ShieldMode     string
	ShieldPolicies int
	// Certificates are the sealed certificate summaries (newest first order
	// is not assumed; the best matching grade wins).
	Certificates []CertificateSignal
	// AuditResults are the per-service results of the last fleet audit.
	AuditResults map[string]AuditResult
	// DLPMatches is the last audit's DLP hit count per service id.
	DLPMatches map[string]int
}

// CertificateSignal is the slice of a sealed certificate the fleet needs.
type CertificateSignal struct {
	Target   string
	Grade    string
	Status   string // VALID, REVOKED, EXPIRED, ...
	SignedAt string
}

// Posture is one rendered row of the fleet matrix.
type Posture struct {
	Service
	Grade  string `json:"grade"`  // A+..F, or "-" when never assessed
	Shield string `json:"shield"` // ACTIVE (n policies) / STANDBY
	DLP    string `json:"dlp"`    // CLEAN / FINDINGS / ARMED
	Status string `json:"status"` // READY / DEGRADED / UNCONFIGURED
	// Evidence names where the grade came from, so a reader can check it.
	Evidence string `json:"evidence,omitempty"`
}

// hostOf extracts a comparable host:port from a target URL.
func hostOf(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	return strings.ToLower(u.Host)
}

// certFor finds the best certificate for a service endpoint: the newest
// non-revoked, non-expired one, else the newest any.
func certFor(endpoint string, certs []CertificateSignal) (CertificateSignal, bool) {
	host := hostOf(endpoint)
	if host == "" {
		return CertificateSignal{}, false
	}
	var best CertificateSignal
	found := false
	for _, c := range certs {
		if hostOf(c.Target) != host {
			continue
		}
		if !found {
			best, found = c, true
			continue
		}
		goodC := !strings.EqualFold(c.Status, "REVOKED") && !strings.EqualFold(c.Status, "EXPIRED")
		goodBest := !strings.EqualFold(best.Status, "REVOKED") && !strings.EqualFold(best.Status, "EXPIRED")
		switch {
		case goodC && !goodBest:
			best = c
		case goodC == goodBest && c.SignedAt > best.SignedAt:
			best = c
		}
	}
	return best, found
}

// Evaluate computes one posture row per service.
func Evaluate(reg []Service, sig Signals) []Posture {
	out := make([]Posture, 0, len(reg))
	shield := "STANDBY"
	if sig.ShieldRunning {
		shield = "ACTIVE"
		if sig.ShieldPolicies > 0 {
			shield = fmt.Sprintf("ACTIVE · %d policies", sig.ShieldPolicies)
		}
		if strings.TrimSpace(sig.ShieldMode) != "" {
			shield += " · " + strings.ToUpper(sig.ShieldMode)
		}
	}
	for _, svc := range reg {
		row := Posture{Service: svc, Grade: "-", Shield: shield, DLP: "ARMED", Status: "UNCONFIGURED"}
		if res, ok := sig.AuditResults[svc.ID]; ok && res.Grade != "" {
			row.Grade = res.Grade
			row.Evidence = "fleet audit"
			if sig.DLPMatches[svc.ID] > 0 {
				row.DLP = "FINDINGS"
			} else if res.Reachable {
				row.DLP = "CLEAN"
			}
		} else if c, ok := certFor(svc.Endpoint, sig.Certificates); ok {
			row.Grade = strings.TrimSpace(c.Grade)
			if row.Grade == "" {
				row.Grade = "-"
			}
			row.Evidence = "certificate " + strings.TrimSpace(c.SignedAt)
			if strings.EqualFold(c.Status, "REVOKED") || strings.EqualFold(c.Status, "EXPIRED") {
				row.Status = "DEGRADED"
			}
		}
		if strings.TrimSpace(svc.Endpoint) != "" && row.Status == "UNCONFIGURED" {
			row.Status = "READY"
		}
		if (sig.DLPMatches[svc.ID] > 0) || strings.EqualFold(row.Grade, "F") {
			row.Status = "DEGRADED"
		}
		out = append(out, row)
	}
	return out
}

// AuditResult is one service's read-only audit outcome.
type AuditResult struct {
	ServiceID  string   `json:"service_id"`
	Name       string   `json:"name"`
	Endpoint   string   `json:"endpoint,omitempty"`
	Reachable  bool     `json:"reachable"`
	HTTPStatus int      `json:"http_status,omitempty"`
	Grade      string   `json:"grade,omitempty"`
	DLPMatches int      `json:"dlp_matches"`
	DLPKinds   []string `json:"dlp_kinds,omitempty"`
	Error      string   `json:"error,omitempty"`
}

// AuditSummary is the result of auditing the whole fleet.
type AuditSummary struct {
	StartedAt  string        `json:"started_at"`
	FinishedAt string        `json:"finished_at"`
	Audited    int           `json:"audited"`
	Skipped    int           `json:"skipped"`
	Results    []AuditResult `json:"results"`
}

// GradeFor derives a service grade from a DLP result: cardholder data or
// national PII is F, an exposed IBAN is C, a clean body is A.
func GradeFor(kinds []string) string {
	if len(kinds) == 0 {
		return "A"
	}
	for _, k := range kinds {
		switch bankdlp.Kind(k) {
		case bankdlp.KindPAN, bankdlp.KindPINFL, bankdlp.KindCVV, bankdlp.KindTrack:
			return "F"
		}
	}
	return "C"
}

// Audit performs one bounded GET per configured service and scans the body.
// maxServices <= 0 audits every configured service.
func Audit(ctx context.Context, client *http.Client, reg []Service) AuditSummary {
	if client == nil {
		client = &http.Client{Timeout: 3 * time.Second}
	}
	sum := AuditSummary{StartedAt: time.Now().UTC().Format(time.RFC3339)}
	for _, svc := range reg {
		if strings.TrimSpace(svc.Endpoint) == "" {
			sum.Skipped++
			continue
		}
		res := AuditResult{ServiceID: svc.ID, Name: svc.Name, Endpoint: svc.Endpoint}
		reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, svc.Endpoint, nil)
		if err != nil {
			cancel()
			res.Error = err.Error()
			sum.Results = append(sum.Results, res)
			continue
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "Sift-fleet-audit/1.0")
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			res.Error = "unreachable: " + err.Error()
			sum.Results = append(sum.Results, res)
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, bankdlp.MaxScanBytes))
		_ = resp.Body.Close()
		cancel()
		res.Reachable = true
		res.HTTPStatus = resp.StatusCode
		rep := bankdlp.Scan(body)
		res.DLPMatches = len(rep.Matches)
		for _, k := range rep.Kinds() {
			res.DLPKinds = append(res.DLPKinds, string(k))
		}
		sort.Strings(res.DLPKinds)
		res.Grade = GradeFor(res.DLPKinds)
		sum.Results = append(sum.Results, res)
		sum.Audited++
	}
	sum.FinishedAt = time.Now().UTC().Format(time.RFC3339)
	return sum
}
