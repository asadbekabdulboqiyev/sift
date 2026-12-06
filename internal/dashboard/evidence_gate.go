package dashboard

import (
	"encoding/json"
	"net/http"
	"strings"
)

type evidenceGateRequest struct {
	Audit360 map[string]any `json:"audit360"`
	Pentest  map[string]any `json:"pentest"`
	URL      map[string]any `json:"url"`
	Policy   struct {
		MaxAuditRisk        string  `json:"max_audit_risk"`        // Low Risk|Moderate Risk|Critical Risk
		MinAuditScore       int     `json:"min_audit_score"`       // 0-100
		MaxPentestHigh      int     `json:"max_pentest_high"`      // default 0
		MaxPentestCritical  int     `json:"max_pentest_critical"`  // default 0
		DisallowRiskyURL    *bool   `json:"disallow_risky_url"`    // default true
	} `json:"policy"`
}

type evidenceGateResponse struct {
	OK      bool     `json:"ok"`
	Pass    bool     `json:"pass"`
	Reasons []string `json:"reasons,omitempty"`
	Checks  []string `json:"checks,omitempty"`
}

func (s *Server) handleEvidenceGate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.Header().Set("Content-Type", "application/json"); w.WriteHeader(http.StatusMethodNotAllowed); writeJSON(w, evidenceGateResponse{OK:false, Pass:false, Reasons:[]string{"method not allowed"}})
		return
	}
	var req evidenceGateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.Header().Set("Content-Type", "application/json"); w.WriteHeader(http.StatusBadRequest); writeJSON(w, evidenceGateResponse{OK:false, Pass:false, Reasons:[]string{"invalid JSON body"}})
		return
	}
	if req.Pentest == nil {
		req.Pentest = s.loadLatestPentestReport()
	}
	// no implicit audit360 load (in-memory only) - caller should provide
	reasons := []string{}
	checks := []string{}
	pass := true
	disallowRiskyURL := true
	if req.Policy.DisallowRiskyURL != nil { disallowRiskyURL = *req.Policy.DisallowRiskyURL }
	minAuditScore := req.Policy.MinAuditScore
	maxHigh := req.Policy.MaxPentestHigh
	maxCrit := req.Policy.MaxPentestCritical
	maxRisk := strings.TrimSpace(req.Policy.MaxAuditRisk)
	if maxRisk == "" { maxRisk = "Moderate Risk" }

	if req.Audit360 != nil {
		checks = append(checks, "audit360 provided")
		score := intFromAny(req.Audit360["resilience_score"])
		risk := strings.TrimSpace(strFromAny(req.Audit360["risk_level"]))
		if minAuditScore > 0 && score < minAuditScore {
			pass = false
			reasons = append(reasons, "audit360 score below minimum")
		}
		if risk != "" && riskRank(risk) > riskRank(maxRisk) {
			pass = false
			reasons = append(reasons, "audit360 risk level exceeds policy")
		}
		if risk == "" {
			reasons = append(reasons, "audit360 risk level missing")
		}
		checks = append(checks, "audit360 evaluated")
	} else {
		checks = append(checks, "audit360 not provided (skipped)")
	}

	if req.Pentest != nil {
		checks = append(checks, "pentest provided/latest")
		critical := intFromAny(req.Pentest["critical"])
		high := intFromAny(req.Pentest["high"])
		// also support nested summary
		if v, ok := req.Pentest["summary"].(map[string]any); ok {
			if critical == 0 { critical = intFromAny(v["critical"]) }
			if high == 0 { high = intFromAny(v["high"]) }
		}
		if critical > maxCrit { pass = false; reasons = append(reasons, "pentest critical findings exceed policy") }
		if high > maxHigh { pass = false; reasons = append(reasons, "pentest high findings exceed policy") }
		checks = append(checks, "pentest evaluated")
	} else {
		checks = append(checks, "pentest not available (skipped)")
	}

	if req.URL != nil {
		checks = append(checks, "url check provided")
		verdict := strings.ToUpper(strings.TrimSpace(strFromAny(req.URL["verdict"])))
		if disallowRiskyURL && verdict == "RISKY" {
			pass = false
			reasons = append(reasons, "url safety verdict is RISKY")
		}
		checks = append(checks, "url check evaluated")
	} else {
		checks = append(checks, "url check not provided (skipped)")
	}

	if len(checks) == 0 { checks = append(checks, "no evidence provided") }
	w.Header().Set("Content-Type", "application/json"); writeJSON(w, evidenceGateResponse{OK:true, Pass:pass, Reasons:reasons, Checks:checks})
}

func (s *Server) loadLatestPentestReport() map[string]any {
	rec, err := loadLastPentest()
	if err != nil || (rec.ScannedAt == "" && rec.Target == "") { return nil }
	b, err := json.Marshal(rec.Report)
	if err != nil { return nil }
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil { return nil }
	// also expose top-level summary counts for gate evaluation convenience
	if m["critical"] == nil { m["critical"] = rec.Critical }
	if m["high"] == nil { m["high"] = rec.High }
	return m
}

func strFromAny(v any) string {
	switch x := v.(type) {
	case string:
		return x
	default:
		return ""
	}
}
func intFromAny(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case int64:
		return int(x)
	case json.Number:
		n, _ := x.Int64(); return int(n)
	default:
		return 0
	}
}
func riskRank(s string) int {
	s = strings.ToLower(strings.TrimSpace(s))
	switch {
	case strings.Contains(s, "critical"): return 3
	case strings.Contains(s, "moderate"): return 2
	case strings.Contains(s, "low"): return 1
	default: return 0
	}
}
