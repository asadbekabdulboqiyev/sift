package main

import (
	"encoding/json"
	"fmt"

	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
	"github.com/asadbekabdulboqiyev/sift/internal/compliance"
)

// evidenceIndexSchema versions the machine-readable index emitted by
// `Sift certificate --v6 --evidence-index`.
const evidenceIndexSchema = "sift-evidence-index/v1"

// evidenceIndexDoc is the whole index: one row per signed control, each with
// its status, the evidence that produced it and the tests proving the mapping.
type evidenceIndexDoc struct {
	Schema        string             `json:"schema"`
	CertificateID string             `json:"certificate_id"`
	Target        string             `json:"target"`
	Controls      []evidenceIndexRow `json:"controls"`
}

type evidenceIndexRow struct {
	Framework string   `json:"framework"`
	ID        string   `json:"id"`
	Title     string   `json:"title"`
	Status    string   `json:"status"` // PASS | FAIL | NOT_TESTED
	Evidence  string   `json:"evidence,omitempty"`
	Tests     []string `json:"tests,omitempty"`
}

// buildEvidenceIndex projects a v6 certificate's signed compliance matrix into
// a machine-readable index. Statuses are the matrix's own (never upgraded);
// the tests come from the embedded, drift-checked profile index.
func buildEvidenceIndex(cert *certificate.Certificate) (evidenceIndexDoc, error) {
	if cert == nil || cert.Institutional == nil {
		return evidenceIndexDoc{}, fmt.Errorf("--evidence-index requires an ss-cert/v6 certificate (--v6)")
	}
	doc := evidenceIndexDoc{
		Schema:        evidenceIndexSchema,
		CertificateID: cert.CertificateID,
		Target:        cert.Assessment.Target,
	}
	seen := map[string]bool{}
	for _, r := range cert.Institutional.ComplianceMatrix {
		key := r.Framework + "\x00" + r.ID
		if seen[key] {
			continue
		}
		seen[key] = true
		row := evidenceIndexRow{
			Framework: r.Framework,
			ID:        r.ID,
			Title:     r.Title,
			Status:    r.Status,
			Evidence:  r.Evidence,
		}
		if id, ok := compliance.ProfileForFramework(r.Framework); ok {
			row.Tests = compliance.Tests(id)
		}
		doc.Controls = append(doc.Controls, row)
	}
	return doc, nil
}

// writeEvidenceIndex writes the index for cert to path, or exits fatally.
func writeEvidenceIndex(cert *certificate.Certificate, path string) {
	doc, err := buildEvidenceIndex(cert)
	if err != nil {
		fatal(fmt.Errorf("certificate: %w", err))
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		fatal(fmt.Errorf("certificate: encode evidence index: %w", err))
	}
	raw = append(raw, '\n')
	if err := atomicWriteFile(path, raw, 0o644); err != nil { // #nosec G306 G703 -- path is the caller's own CLI output target
		fatal(fmt.Errorf("certificate: write evidence index: %w", err))
	}
}
