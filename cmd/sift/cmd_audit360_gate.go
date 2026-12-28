package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/audit360"
)

type audit360GateJSON struct {
	OK             bool     `json:"ok"`
	Report         string   `json:"report"`
	ValidSignature bool     `json:"valid_signature"`
	Score          int      `json:"score"`
	RiskLevel      string   `json:"risk_level,omitempty"`
	CertificateID  string   `json:"certificate_id,omitempty"`
	MinScore       int      `json:"min_score"`
	MaxRisk        string   `json:"max_risk,omitempty"`
	Failures       []string `json:"failures,omitempty"`
	Error          string   `json:"error,omitempty"`
}

func cmdAudit360Gate(args []string) {
	fs := flag.NewFlagSet("audit360 gate", flag.ContinueOnError)
	var (
		minScore int
		maxRisk  string
		key      string
		asJSON   bool
		quiet    bool
	)
	fs.IntVar(&minScore, "min-score", 0, "minimum resilience score required (0 disables)")
	fs.StringVar(&maxRisk, "max-risk", "", "maximum allowed risk level: low|moderate|high|critical (empty disables)")
	fs.StringVar(&key, "key", "", "pin signer public key (hex)")
	fs.BoolVar(&asJSON, "json", false, "machine-readable verdict")
	fs.BoolVar(&quiet, "quiet", false, "print nothing on pass")

	var positional []string
	rest := args
	for {
		if err := fs.Parse(rest); err != nil {
			exitProcess(2)
		}
		if fs.NArg() == 0 {
			break
		}
		positional = append(positional, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	if len(positional) != 1 {
		fmt.Fprintln(os.Stderr, "error: usage: sift audit360 gate <report.json> [--min-score N] [--max-risk moderate] [--key HEX]")
		exitProcess(2)
	}
	path := positional[0]
	res := audit360GateJSON{Report: path, MinScore: minScore, MaxRisk: strings.ToLower(strings.TrimSpace(maxRisk))}

	raw, err := readAudit360Report(path)
	if err != nil {
		res.Error = err.Error()
		emitAudit360Gate(res, asJSON, quiet)
		exitProcess(1)
	}
	if inner, ok, err := unwrapAudit360Download(raw); err != nil {
		res.Error = "parse report: " + err.Error()
		emitAudit360Gate(res, asJSON, quiet)
		exitProcess(1)
	} else if ok {
		raw = inner
	}
	var report audit360.Audit360Report
	if err := json.Unmarshal(raw, &report); err != nil {
		res.Error = "parse report: " + err.Error()
		emitAudit360Gate(res, asJSON, quiet)
		exitProcess(1)
	}
	res.Score = report.ResilienceScore
	res.RiskLevel = report.RiskLevel
	res.CertificateID = report.CertificateID

	_, err = audit360.VerifyReport(&report, key)
	res.ValidSignature = err == nil
	if err != nil {
		res.Failures = append(res.Failures, "signature: "+err.Error())
	}
	if minScore > 0 && report.ResilienceScore < minScore {
		res.Failures = append(res.Failures, fmt.Sprintf("score %d < min-score %d", report.ResilienceScore, minScore))
	}
	if res.MaxRisk != "" {
		got := riskRank(report.RiskLevel)
		max := riskRank(res.MaxRisk)
		if max == 0 {
			res.Failures = append(res.Failures, "invalid --max-risk value: "+res.MaxRisk+" (use low|moderate|high|critical)")
		}
		if got == 0 && strings.TrimSpace(report.RiskLevel) != "" {
			res.Failures = append(res.Failures, "unknown report risk level: "+report.RiskLevel)
		}
		if got > 0 && max > 0 && got > max {
			res.Failures = append(res.Failures, fmt.Sprintf("risk %s exceeds max-risk %s", report.RiskLevel, res.MaxRisk))
		}
	}
	res.OK = len(res.Failures) == 0 && res.Error == ""
	emitAudit360Gate(res, asJSON, quiet)
	if !res.OK {
		exitProcess(1)
	}
}

func riskRank(v string) int {
	s := strings.ToLower(strings.TrimSpace(v))
	s = strings.TrimSuffix(s, " risk")
	s = strings.TrimSpace(s)
	switch s {
	case "low":
		return 1
	case "moderate", "medium":
		return 2
	case "high":
		return 3
	case "critical":
		return 4
	default:
		return 0
	}
}

func emitAudit360Gate(res audit360GateJSON, asJSON, quiet bool) {
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return
	}
	if res.OK {
		if quiet {
			return
		}
		fmt.Println("PASS — audit360 quality gate")
		fmt.Printf("  report: %s\n", audit360Display(res.Report))
		fmt.Printf("  score:  %d\n", res.Score)
		fmt.Printf("  risk:   %s\n", audit360Display(res.RiskLevel))
		fmt.Printf("  cert:   %s\n", audit360Display(res.CertificateID))
		return
	}
	fmt.Fprintln(os.Stderr, "FAIL — audit360 quality gate")
	for _, f := range res.Failures {
		fmt.Fprintln(os.Stderr, "  -", f)
	}
	if res.Error != "" {
		fmt.Fprintln(os.Stderr, "  -", res.Error)
	}
}
