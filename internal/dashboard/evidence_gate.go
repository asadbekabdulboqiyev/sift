package dashboard

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
)

type evidenceGatePolicy struct {
	MaxAuditRisk       string `json:"max_audit_risk"`       // Low Risk|Moderate Risk|Critical Risk
	MinAuditScore      any    `json:"min_audit_score"`      // 0-100
	MaxPentestHigh     any    `json:"max_pentest_high"`     // default 0
	MaxPentestCritical any    `json:"max_pentest_critical"` // default 0
	DisallowRiskyURL   *bool  `json:"disallow_risky_url"`   // default true
}

type evidenceGateRequest struct {
	Audit360 map[string]any     `json:"audit360"`
	Pentest  map[string]any     `json:"pentest"`
	URL      map[string]any     `json:"url"`
	Preset   string             `json:"preset"` // strict|balanced|demo
	Policy   evidenceGatePolicy `json:"policy"`
}

type evidenceGatePolicyOut struct {
	MaxAuditRisk       string `json:"max_audit_risk"`
	MinAuditScore      int    `json:"min_audit_score"`
	MaxPentestHigh     int    `json:"max_pentest_high"`
	MaxPentestCritical int    `json:"max_pentest_critical"`
	DisallowRiskyURL   bool   `json:"disallow_risky_url"`
}

type evidenceGateAuditSummary struct {
	Provided        bool   `json:"provided"`
	ResilienceScore int    `json:"resilience_score,omitempty"`
	RiskLevel       string `json:"risk_level,omitempty"`
}

type evidenceGatePentestSummary struct {
	Provided bool   `json:"provided"`
	Critical int    `json:"critical,omitempty"`
	High     int    `json:"high,omitempty"`
	Source   string `json:"source,omitempty"`
}

type evidenceGateURLSummary struct {
	Provided bool   `json:"provided"`
	Verdict  string `json:"verdict,omitempty"`
}

type evidenceGateSummary struct {
	Audit360 evidenceGateAuditSummary   `json:"audit360"`
	Pentest  evidenceGatePentestSummary `json:"pentest"`
	URL      evidenceGateURLSummary     `json:"url"`
}

type evidenceGateResponse struct {
	OK      bool                  `json:"ok"`
	Pass    bool                  `json:"pass"`
	Preset  string                `json:"preset,omitempty"`
	Reasons []string              `json:"reasons,omitempty"`
	Checks  []string              `json:"checks,omitempty"`
	Policy  evidenceGatePolicyOut `json:"policy"`
	Summary evidenceGateSummary   `json:"summary"`
}

func (s *Server) handleEvidenceGate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusMethodNotAllowed)
		writeJSON(w, evidenceGateResponse{OK: false, Pass: false, Reasons: []string{"method not allowed"}, Policy: defaultEvidenceGatePolicy()})
		return
	}
	var req evidenceGateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, evidenceGateResponse{OK: false, Pass: false, Reasons: []string{"invalid JSON body"}, Policy: defaultEvidenceGatePolicy()})
		return
	}

	preset := strings.ToLower(strings.TrimSpace(req.Preset))
	pol := resolveEvidenceGatePolicy(preset, req.Policy)

	pentestSource := "none"
	if req.Pentest != nil {
		pentestSource = "request"
	} else {
		req.Pentest = s.loadLatestPentestReport()
		if req.Pentest != nil {
			pentestSource = "latest"
		}
	}

	reasons := []string{}
	checks := []string{}
	pass := true
	summary := evidenceGateSummary{}

	if req.Audit360 != nil {
		checks = append(checks, "audit360 provided")
		score, scoreFound := extractAuditScore(req.Audit360)
		risk, riskFound := extractAuditRisk(req.Audit360)
		summary.Audit360 = evidenceGateAuditSummary{Provided: true, ResilienceScore: score, RiskLevel: risk}

		if pol.MinAuditScore > 0 {
			if !scoreFound {
				pass = false
				reasons = append(reasons, "audit360 score missing")
			} else if score < pol.MinAuditScore {
				pass = false
				reasons = append(reasons, "audit360 score below minimum")
			}
		}
		if riskFound {
			if riskRank(risk) == 0 {
				pass = false
				reasons = append(reasons, "audit360 risk level invalid")
			} else if riskRank(risk) > riskRank(pol.MaxAuditRisk) {
				pass = false
				reasons = append(reasons, "audit360 risk level exceeds policy")
			}
		} else {
			pass = false
			reasons = append(reasons, "audit360 risk level missing")
		}
		checks = append(checks, "audit360 evaluated")
	} else {
		checks = append(checks, "audit360 not provided (skipped)")
	}

	if req.Pentest != nil {
		if pentestSource == "latest" {
			checks = append(checks, "pentest provided/latest")
		} else {
			checks = append(checks, "pentest provided")
		}
		critical, high := extractPentestCounts(req.Pentest)
		summary.Pentest = evidenceGatePentestSummary{Provided: true, Critical: critical, High: high, Source: pentestSource}
		if critical > pol.MaxPentestCritical {
			pass = false
			reasons = append(reasons, "pentest critical findings exceed policy")
		}
		if high > pol.MaxPentestHigh {
			pass = false
			reasons = append(reasons, "pentest high findings exceed policy")
		}
		checks = append(checks, "pentest evaluated")
	} else {
		checks = append(checks, "pentest not available (skipped)")
		summary.Pentest = evidenceGatePentestSummary{Provided: false, Source: "none"}
	}

	if req.URL != nil {
		checks = append(checks, "url check provided")
		verdict := strings.ToUpper(strings.TrimSpace(strFromAny(req.URL["verdict"])))
		if verdict == "" {
			verdict = strings.ToUpper(strings.TrimSpace(strFromAny(req.URL["verdict_label"])))
		}
		summary.URL = evidenceGateURLSummary{Provided: true, Verdict: verdict}
		if verdict == "" {
			pass = false
			reasons = append(reasons, "url verdict missing")
		} else if pol.DisallowRiskyURL && verdict == "RISKY" {
			pass = false
			reasons = append(reasons, "url safety verdict is RISKY")
		}
		checks = append(checks, "url check evaluated")
	} else {
		checks = append(checks, "url check not provided (skipped)")
	}

	if len(checks) == 0 {
		checks = append(checks, "no evidence provided")
	}
	resp := evidenceGateResponse{OK: true, Pass: pass, Preset: preset, Reasons: reasons, Checks: checks, Policy: pol, Summary: summary}
	_ = saveLastEvidenceGate(resp)
	appendEvidenceGateHistory(resp, preset)
	w.Header().Set("Content-Type", "application/json")
	writeJSON(w, resp)
}

func defaultEvidenceGatePolicy() evidenceGatePolicyOut {
	return evidenceGatePolicyOut{
		MaxAuditRisk:       "Moderate Risk",
		MinAuditScore:      0,
		MaxPentestHigh:     0,
		MaxPentestCritical: 0,
		DisallowRiskyURL:   true,
	}
}

func resolveEvidenceGatePolicy(preset string, p evidenceGatePolicy) evidenceGatePolicyOut {
	out := defaultEvidenceGatePolicy()
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "strict":
		out = evidenceGatePolicyOut{MaxAuditRisk: "Low Risk", MinAuditScore: 90, MaxPentestHigh: 0, MaxPentestCritical: 0, DisallowRiskyURL: true}
	case "balanced":
		out = evidenceGatePolicyOut{MaxAuditRisk: "Moderate Risk", MinAuditScore: 70, MaxPentestHigh: 0, MaxPentestCritical: 0, DisallowRiskyURL: true}
	case "demo":
		out = evidenceGatePolicyOut{MaxAuditRisk: "Critical Risk", MinAuditScore: 0, MaxPentestHigh: 5, MaxPentestCritical: 1, DisallowRiskyURL: false}
	}
	if p.DisallowRiskyURL != nil {
		out.DisallowRiskyURL = *p.DisallowRiskyURL
	}
	if v, ok := intFromAnyOK(p.MinAuditScore); ok {
		out.MinAuditScore = clampInt(v, 0, 100)
	}
	if v, ok := intFromAnyOK(p.MaxPentestHigh); ok {
		out.MaxPentestHigh = clampInt(v, 0, 1000000)
	}
	if v, ok := intFromAnyOK(p.MaxPentestCritical); ok {
		out.MaxPentestCritical = clampInt(v, 0, 1000000)
	}
	if s := strings.TrimSpace(p.MaxAuditRisk); s != "" {
		if riskRank(s) > 0 {
			out.MaxAuditRisk = canonicalRiskLabel(s)
		}
		// invalid/unknown risk value: keep default (safe)
	}
	return out
}

func canonicalRiskLabel(s string) string {
	switch riskRank(s) {
	case 1:
		return "Low Risk"
	case 2:
		return "Moderate Risk"
	case 3:
		return "Critical Risk"
	default:
		return "Moderate Risk"
	}
}

func clampInt(v, min, max int) int {
	if v < min {
		return min
	}
	if v > max {
		return max
	}
	return v
}

func (s *Server) loadLatestPentestReport() map[string]any {
	rec, err := loadLastPentest()
	if err != nil || (rec.ScannedAt == "" && rec.Target == "") {
		return nil
	}
	b, err := json.Marshal(rec.Report)
	if err != nil {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil
	}
	// also expose top-level summary counts for gate evaluation convenience
	if _, ok := m["critical"]; !ok {
		m["critical"] = rec.Critical
	}
	if _, ok := m["high"]; !ok {
		m["high"] = rec.High
	}
	// preserve nested report shape info for callers that inspect report.summary
	if m["summary"] == nil {
		m["summary"] = map[string]any{"critical": rec.Critical, "high": rec.High, "medium": rec.Medium, "low": rec.Low, "info": rec.Info}
	}
	return m
}

func extractAuditScore(m map[string]any) (int, bool) {
	// direct fields
	for _, k := range []string{"resilience_score", "score", "overall_score"} {
		if v, ok := intFromAnyOK(m[k]); ok {
			return clampInt(v, 0, 100), true
		}
	}
	// nested scores.overall
	if scores, ok := m["scores"].(map[string]any); ok {
		if v, ok := intFromAnyOK(scores["overall"]); ok {
			return clampInt(v, 0, 100), true
		}
		if v, ok := intFromAnyOK(scores["resilience"]); ok {
			return clampInt(v, 0, 100), true
		}
	}
	// nested report
	if report, ok := m["report"].(map[string]any); ok {
		if v, ok := extractAuditScore(report); ok {
			return v, true
		}
	}
	return 0, false
}

func extractAuditRisk(m map[string]any) (string, bool) {
	for _, k := range []string{"risk_level", "risk", "riskLevel"} {
		if s := strings.TrimSpace(strFromAny(m[k])); s != "" {
			return s, true
		}
	}
	if report, ok := m["report"].(map[string]any); ok {
		if v, ok := extractAuditRisk(report); ok {
			return v, true
		}
	}
	return "", false
}

func extractPentestCounts(m map[string]any) (critical int, high int) {
	critical, _ = extractPentestInt(m, "critical")
	high, _ = extractPentestInt(m, "high")
	return critical, high
}

func extractPentestInt(m map[string]any, key string) (int, bool) {
	// top-level
	if v, ok := intFromAnyOK(m[key]); ok {
		return maxInt(0, v), true
	}
	// common aliases
	aliases := map[string][]string{
		"critical": {"critical_count", "criticals", "critical_findings"},
		"high":     {"high_count", "highs", "high_findings"},
	}
	for _, k := range aliases[key] {
		if v, ok := intFromAnyOK(m[k]); ok {
			return maxInt(0, v), true
		}
	}
	// nested summary
	if summary, ok := m["summary"].(map[string]any); ok {
		if v, ok := intFromAnyOK(summary[key]); ok {
			return maxInt(0, v), true
		}
		for _, k := range aliases[key] {
			if v, ok := intFromAnyOK(summary[k]); ok {
				return maxInt(0, v), true
			}
		}
		// some shapes: summary.counts.critical
		if counts, ok := summary["counts"].(map[string]any); ok {
			if v, ok := intFromAnyOK(counts[key]); ok {
				return maxInt(0, v), true
			}
		}
	}
	// nested report (and report.summary)
	if report, ok := m["report"].(map[string]any); ok {
		if v, ok := extractPentestInt(report, key); ok {
			return v, true
		}
	}
	// nested result/findings containers occasionally used
	for _, container := range []string{"result", "findings_summary"} {
		if nested, ok := m[container].(map[string]any); ok {
			if v, ok := extractPentestInt(nested, key); ok {
				return v, true
			}
		}
	}
	return 0, false
}

func strFromAny(v any) string {
	switch x := v.(type) {
	case string:
		return x
	default:
		return ""
	}
}

func intFromAnyOK(v any) (int, bool) {
	switch x := v.(type) {
	case float64:
		return int(x), true
	case float32:
		return int(x), true
	case int:
		return x, true
	case int64:
		return int(x), true
	case int32:
		return int(x), true
	case json.Number:
		n, err := x.Int64()
		if err != nil {
			// try float
			f, err2 := x.Float64()
			if err2 != nil {
				return 0, false
			}
			return int(f), true
		}
		return int(n), true
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return 0, false
		}
		// simple integer parse without importing strconv for minimal diff; but strconv is better
		// handle optional sign and digits
		neg := false
		if strings.HasPrefix(s, "-") {
			neg = true
			s = strings.TrimPrefix(s, "-")
		} else if strings.HasPrefix(s, "+") {
			s = strings.TrimPrefix(s, "+")
		}
		if s == "" {
			return 0, false
		}
		n := 0
		for _, r := range s {
			if r < '0' || r > '9' {
				return 0, false
			}
			n = n*10 + int(r-'0')
		}
		if neg {
			n = -n
		}
		return n, true
	default:
		return 0, false
	}
}

func riskRank(s string) int {
	s = strings.ToLower(strings.TrimSpace(s))
	switch {
	case strings.Contains(s, "critical") || strings.Contains(s, "high"):
		return 3
	case strings.Contains(s, "moderate") || strings.Contains(s, "medium"):
		return 2
	case strings.Contains(s, "low"):
		return 1
	default:
		return 0
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

type lastEvidenceGateRecord struct {
	EvaluatedAt string               `json:"evaluated_at"`
	Result      evidenceGateResponse `json:"result"`
}

func lastEvidenceGatePath() string {
	return filepath.Join(authz.ConfigHome(), "last-evidence-gate.json")
}

func saveLastEvidenceGate(resp evidenceGateResponse) error {
	rec := lastEvidenceGateRecord{EvaluatedAt: time.Now().UTC().Format(time.RFC3339), Result: resp}
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	path := lastEvidenceGatePath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func loadLastEvidenceGate() (lastEvidenceGateRecord, error) {
	var rec lastEvidenceGateRecord
	b, err := os.ReadFile(lastEvidenceGatePath())
	if err != nil {
		return rec, err
	}
	err = json.Unmarshal(b, &rec)
	return rec, err
}

// type evidenceGateHistoryEntry is one CI/audit-traceable record of a gate
// evaluation. Append-only JSONL: each line is a self-contained JSON object.
type evidenceGateHistoryEntry struct {
	EvaluatedAt string                `json:"evaluated_at"`
	Preset      string                `json:"preset"`
	Pass        bool                  `json:"pass"`
	Policy      evidenceGatePolicyOut `json:"policy"`
	Summary     evidenceGateSummary   `json:"summary"`
	Checks      []string              `json:"checks"`
	Reasons     []string              `json:"reasons"`
}

func evidenceGateHistoryPath() string {
	return filepath.Join(authz.ConfigHome(), "evidence-gate-history.jsonl")
}

// appendEvidenceGateHistory appends one JSONL line for CI/audit traceability.
// It never fails the request if the append itself fails.
func appendEvidenceGateHistory(resp evidenceGateResponse, preset string) {
	entry := evidenceGateHistoryEntry{
		EvaluatedAt: time.Now().UTC().Format(time.RFC3339),
		Preset:      preset,
		Pass:        resp.Pass,
		Policy:      resp.Policy,
		Summary:     resp.Summary,
		Checks:      resp.Checks,
		Reasons:     resp.Reasons,
	}
	b, err := json.Marshal(entry)
	if err != nil {
		return
	}
	b = append(b, '\n')
	path := evidenceGateHistoryPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return
	}
	// #nosec G304 -- path is a fixed per-user history file, not attacker input.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	_, _ = f.Write(b)
}

// handleEvidenceGateHistory returns the last N gate history records (newest
// first) for CI/audit review. Defaults to 50; capped at 1000.
func (s *Server) handleEvidenceGateHistory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusMethodNotAllowed)
		writeJSON(w, map[string]any{"ok": false, "error": "GET required"})
		return
	}
	if !sameOrigin(r) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		writeJSON(w, map[string]any{"ok": false, "error": "cross-origin requests are not allowed"})
		return
	}
	limit := 50
	if v := strings.TrimSpace(r.URL.Query().Get("limit")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}
	path := evidenceGateHistoryPath()
	w.Header().Set("Content-Type", "application/json")
	// #nosec G304 -- path is a fixed per-user history file, not attacker input.
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			writeJSON(w, map[string]any{"ok": true, "history": []any{}, "count": 0, "path": path})
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	var out []any
	start := 0
	if len(lines) > limit {
		start = len(lines) - limit
	}
	for i := start; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		var entry evidenceGateHistoryEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			continue
		}
		out = append(out, entry)
	}
	// newest first
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	writeJSON(w, map[string]any{"ok": true, "history": out, "count": len(out), "path": path})
}

func (s *Server) handleEvidenceGateLatest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusMethodNotAllowed)
		writeJSON(w, map[string]any{"ok": false, "error": "GET required"})
		return
	}
	if !sameOrigin(r) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		writeJSON(w, map[string]any{"ok": false, "error": "cross-origin requests are not allowed"})
		return
	}
	rec, err := loadLastEvidenceGate()
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		if os.IsNotExist(err) {
			writeJSON(w, map[string]any{"exists": false})
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, map[string]any{"exists": true, "evaluated_at": rec.EvaluatedAt, "result": rec.Result})
}
