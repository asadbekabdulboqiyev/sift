package audit360

import (
	"math"
	"strings"
	"time"
)

// Live event kinds streamed during a run (SSE "event:" names).
const (
	LiveWeakness = "weakness"
	LiveLoad     = "load"
	LiveSeal     = "seal"
)

// Seal step identifiers and statuses. The three steps are the ones an auditor
// can verify afterwards: the Ed25519 signature, the transparency-log anchor
// and the witness cosignature.
const (
	SealSigned  = "signed"
	SealMerkle  = "merkle"
	SealWitness = "witness"

	SealRunning   = "running"
	SealCompleted = "completed"
	SealFailed    = "failed"
	SealSkipped   = "skipped"
)

// WeaknessEvent is one attack path as it is discovered. It mirrors the field
// names of the final attack-surface graph, so the War Room can feed the same
// renderer the report uses.
type WeaknessEvent struct {
	Index           int     `json:"index"`
	Title           string  `json:"title"`
	Severity        string  `json:"severity"`
	Score           float64 `json:"score"`
	Confidence      string  `json:"confidence,omitempty"`
	AttackTactic    string  `json:"attack_tactic,omitempty"`
	AttackTechnique string  `json:"attack_technique,omitempty"`
	OWASP           string  `json:"owasp,omitempty"`
	CWE             string  `json:"cwe,omitempty"`
	Vector          string  `json:"vector,omitempty"`
	Impact          string  `json:"impact,omitempty"`
	Source          string  `json:"source,omitempty"`
}

// LoadPoint is one live measurement of the breaking-point ramp.
type LoadPoint struct {
	TMS      int     `json:"t_ms"`
	Users    int     `json:"users"`
	Requests uint64  `json:"requests"`
	RPS      float64 `json:"rps"`
	P99MS    float64 `json:"p99_ms"`
	ErrorPct float64 `json:"error_pct"`
	Safe     bool    `json:"safe"`
	Breached bool    `json:"breached,omitempty"`
}

// SealStep is one step of the cryptographic seal, streamed as it happens.
type SealStep struct {
	Step          string `json:"step"`
	Label         string `json:"label"`
	Status        string `json:"status"`
	Detail        string `json:"detail,omitempty"`
	CertificateID string `json:"certificate_id,omitempty"`
}

// LiveEvent is one fine-grained event on the SSE stream. Type selects which
// field is set, exactly like Event.Type selects the job payloads.
type LiveEvent struct {
	Type string `json:"type"`
	// Seq orders the events of one job. A reconnecting SSE client sends it
	// back as Last-Event-ID and a polling client as ?after=, so no event is
	// lost or replayed twice.
	Seq      uint64         `json:"seq,omitempty"`
	At       time.Time      `json:"at"`
	Weakness *WeaknessEvent `json:"weakness,omitempty"`
	Load     *LoadPoint     `json:"load,omitempty"`
	Seal     *SealStep      `json:"seal,omitempty"`
}

// sealLabels names the seal steps in the order they happen.
var sealLabels = map[string]string{
	SealSigned:  "Signed (Ed25519)",
	SealMerkle:  "Merkle Logged (STL)",
	SealWitness: "Witness Cosigned",
}

// sealEvent builds one seal event with its human label.
func sealEvent(step, status, detail, certID string) LiveEvent {
	return LiveEvent{
		Type: LiveSeal,
		Seal: &SealStep{
			Step:          step,
			Label:         sealLabels[step],
			Status:        status,
			Detail:        detail,
			CertificateID: certID,
		},
	}
}

// loadPoint normalizes one telemetry read into a streamable point. It clamps
// negative and non-finite values (a partially initialized telemetry must never
// emit a negative RPS) and marks a point safe only with a meaningful sample
// and both thresholds met, the same rule the breach detector uses.
func loadPoint(elapsed time.Duration, users int, rps, p99ms, errPct float64, total uint64, breached bool) LoadPoint {
	if users < 0 {
		users = 0
	}
	return LoadPoint{
		TMS:      int(elapsed.Milliseconds()),
		Users:    users,
		Requests: total,
		RPS:      round2(nonNegFinite(rps)),
		P99MS:    round2(nonNegFinite(p99ms)),
		ErrorPct: round2(nonNegFinite(errPct)),
		Safe:     total >= 5 && users >= 1 && nonNegFinite(errPct) <= 5 && nonNegFinite(p99ms) <= 2000,
		Breached: breached,
	}
}

func round2(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return math.Round(v*100) / 100
}

// weaknessEvents turns findings into per-path events, skipping paths already
// streamed. Index is a running 1-based counter across both calls (after the
// scan and after the load assessment), so the War Room numbers the feed the
// same way the final graph orders it.
func weaknessEvents(target string, findings []Finding, seen map[string]bool, next *int) []LiveEvent {
	g := attackSurfaceFor(target, findings)
	label := func(id string) string {
		for _, n := range g.Nodes {
			if n.ID == id {
				return n.Label
			}
		}
		return ""
	}
	out := make([]LiveEvent, 0, len(g.Paths))
	for _, p := range g.Paths {
		ev := WeaknessEvent{
			Title:           p.PoC.Title,
			Severity:        p.Severity,
			Score:           p.Score,
			Confidence:      p.Confidence,
			AttackTactic:    p.AttackTactic,
			AttackTechnique: p.AttackTechnique,
			OWASP:           p.OWASP,
			CWE:             p.CWE,
			Vector:          label(p.Vector),
			Impact:          label(p.Impact),
		}
		key := strings.ToLower(ev.Title) + "|" + ev.Impact
		if seen[key] {
			continue
		}
		seen[key] = true
		*next++
		ev.Index = *next
		out = append(out, LiveEvent{Type: LiveWeakness, Weakness: &ev})
	}
	return out
}
