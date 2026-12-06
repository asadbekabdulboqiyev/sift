package dashboard

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/audit360"
)

func buildAudit360EvidencePack(jobID, state string, report *audit360.Audit360Report) ([]byte, error) {
	if report == nil {
		return nil, fmt.Errorf("nil report")
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(name string, b []byte) error {
		h := &zip.FileHeader{Name: name, Method: zip.Deflate}
		h.Modified = time.Now().UTC()
		w, err := zw.CreateHeader(h)
		if err != nil {
			return err
		}
		_, err = w.Write(b)
		return err
	}

	jsonPayload, _ := json.MarshalIndent(map[string]any{"job_id": jobID, "state": state, "report": report}, "", "  ")
	htmlDoc := audit360.RenderHTML(report)
	pdfDoc, err := audit360.RenderPDF(report)
	if err != nil {
		pdfDoc = nil
	}

	check, verifyErr := audit360.VerifyReport(report, "")
	verifyRes := map[string]any{
		"ok":                verifyErr == nil,
		"valid":             verifyErr == nil,
		"certificate_id":    report.CertificateID,
		"target_url":        report.TargetURL,
		"risk_level":        report.RiskLevel,
		"resilience_score":  report.ResilienceScore,
		"timestamp":         report.Timestamp,
		"raw_evidence_hash": report.RawEvidenceHash,
	}
	if check != nil {
		verifyRes["signer_key"] = check.SignerKey
		verifyRes["fingerprint"] = check.Fingerprint
		verifyRes["signed"] = check.Signed
		verifyRes["reason"] = check.Reason
	}
	if verifyErr != nil {
		verifyRes["error"] = verifyErr.Error()
	}
	verifyJSON, _ := json.MarshalIndent(verifyRes, "", "  ")

	// Default gate policy (demo/CI): score>=80, risk<=moderate, signature valid.
	minScore := 80
	maxRisk := "moderate"
	gate := map[string]any{
		"ok":              false,
		"policy":          map[string]any{"min_score": minScore, "max_risk": maxRisk, "require_signature": true},
		"valid_signature": verifyErr == nil,
		"score":           report.ResilienceScore,
		"risk_level":      report.RiskLevel,
	}
	failures := []string{}
	if verifyErr != nil {
		failures = append(failures, "signature: "+verifyErr.Error())
	}
	if report.ResilienceScore < minScore {
		failures = append(failures, fmt.Sprintf("score %d < min-score %d", report.ResilienceScore, minScore))
	}
	if rr, mr := audit360RiskRank(report.RiskLevel), audit360RiskRank(maxRisk); mr > 0 && rr > mr {
		failures = append(failures, fmt.Sprintf("risk %s exceeds max-risk %s", report.RiskLevel, maxRisk))
	}
	if len(failures) == 0 {
		gate["ok"] = true
	} else {
		gate["failures"] = failures
	}
	gateJSON, _ := json.MarshalIndent(gate, "", "  ")

	manifest := map[string]any{
		"pack_type":      "sift.audit360.evidence-pack/v1",
		"generated_at":   time.Now().UTC().Format(time.RFC3339),
		"job_id":         jobID,
		"state":          state,
		"certificate_id": report.CertificateID,
		"target_url":     report.TargetURL,
		"files": []string{
			"report.signed.json",
			"report.signed.html",
			"report.signed.pdf",
			"verify-result.json",
			"gate-result.json",
			"manifest.json",
		},
		"verify_command": "sift audit360 verify report.signed.json",
		"gate_command":   "sift audit360 gate report.signed.json --min-score 80 --max-risk moderate",
	}
	manifestJSON, _ := json.MarshalIndent(manifest, "", "  ")

	if err := add("report.signed.json", jsonPayload); err != nil {
		_ = zw.Close()
		return nil, err
	}
	if err := add("report.signed.html", []byte(htmlDoc)); err != nil {
		_ = zw.Close()
		return nil, err
	}
	if len(pdfDoc) > 0 {
		if err := add("report.signed.pdf", pdfDoc); err != nil {
			_ = zw.Close()
			return nil, err
		}
	}
	if err := add("verify-result.json", verifyJSON); err != nil {
		_ = zw.Close()
		return nil, err
	}
	if err := add("gate-result.json", gateJSON); err != nil {
		_ = zw.Close()
		return nil, err
	}
	if err := add("manifest.json", manifestJSON); err != nil {
		_ = zw.Close()
		return nil, err
	}

	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func audit360RiskRank(v string) int {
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
