package dashboard

// Certificate issuing, download, verify and history from the browser.
//
// The dashboard reuses the CLI's code path — certificate.ParsePentestReport /
// certificate.ParseTemplatesReport, certificate.BuildAssessment /
// certificate.BuildTemplatesAssessment and certificate.Issue — so a certificate
// produced in the browser and one produced in a shell are the same document,
// sealed the same way, and verify identically.
//
// Certificates are persisted in $SIFT_HOME/certificates.jsonl and form
// a hash chain: each certificate stores the SHA-256 of the previous one, so
// removal or re-ordering is detectable during verification.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
	"github.com/asadbekabdulboqiyev/sift/internal/issuer"
	"github.com/asadbekabdulboqiyev/sift/internal/report"
	"github.com/asadbekabdulboqiyev/sift/internal/revocation"
	"github.com/asadbekabdulboqiyev/sift/internal/shared"
	"github.com/asadbekabdulboqiyev/sift/internal/translog"
	"github.com/asadbekabdulboqiyev/sift/internal/transparency"
)

// maxCertificateBody caps a dropped pentest request body.
const maxCertificateBody = 16 << 20

// certificateIssueMu serializes first-time key creation so two tabs dropping a
// report at once cannot both mint a key and race the file.
var certificateIssueMu sync.Mutex

// dashboardCertificateKeyPath is the same persistent sealing identity the CLI
// uses, so certificates issued from either entry point share one signer.
func dashboardCertificateKeyPath() string {
	return filepath.Join(authz.ConfigHome(), "certificate-key.pem")
}

type certificateIssueRequest struct {
	Report              json.RawMessage `json:"report"`
	Issuer              string          `json:"issuer,omitempty"`
	ExperimentReference string          `json:"experiment_reference,omitempty"`
	Organization        string          `json:"organization,omitempty"`
}

func loadDashboardSealingKey() (*attest.Keypair, bool, error) {
	certificateIssueMu.Lock()
	defer certificateIssueMu.Unlock()
	kp, created, err := attest.LoadOrCreateKeypairPEM(dashboardCertificateKeyPath())
	if err != nil {
		return nil, false, err
	}
	return kp, created, nil
}

// loadDashboardSigningKeyForPublicHex returns the keypair whose public key
// is wantHex: the current sealing key, or the archived key rotation saved
// under "<key>.<first-16-hex>.pem" when the artifact was issued before a
// rotation. Rotation archives the old key precisely "so old certificates
// can still be revoked", but the revoke path only ever loaded the current
// key — after a rotation every pre-rotation certificate revoked locally
// with no signed proof, so downloads kept verifying as active everywhere
// except this dashboard. The full public key must match the candidate,
// not just the filename prefix.
func loadDashboardSigningKeyForPublicHex(wantHex string) (*attest.Keypair, bool) {
	wantHex = strings.ToLower(strings.TrimSpace(wantHex))
	if len(wantHex) < 16 {
		return nil, false
	}
	certificateIssueMu.Lock()
	defer certificateIssueMu.Unlock()
	base := dashboardCertificateKeyPath()
	for _, path := range []string{base, base + "." + wantHex[:16] + ".pem"} {
		kp, err := attest.LoadKeypairPEM(path)
		if err != nil {
			continue
		}
		if strings.EqualFold(hex.EncodeToString(kp.Public), wantHex) {
			return kp, true
		}
	}
	return nil, false
}

// handleCertificateIssue turns a pentest report into a signed certificate and
// stores it in the local certificate store.
//
// Request body: {"report": <pentest json>, "issuer": "..."} or bare pentest json.
// Response: the certificate JSON (ss-cert/v2), including its printable HTML.
func (s *Server) handleCertificateIssue(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeCertificateJSONError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	if !sameOrigin(r) {
		writeCertificateJSONError(w, http.StatusForbidden, "cross-origin requests are not allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxCertificateBody)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		log.Printf("dashboard: read certificate issue body: %v", err)
		writeCertificateJSONError(w, http.StatusBadRequest, "unable to read report body")
		return
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		writeCertificateJSONError(w, http.StatusBadRequest, "empty body — drop a pentest report JSON")
		return
	}

	var req certificateIssueRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		writeCertificateJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	reportRaw := req.Report
	if len(reportRaw) == 0 {
		reportRaw = raw
	}
	issuer := strings.TrimSpace(req.Issuer)
	if issuer == "" {
		issuer = "Sift Security Lab — Asadbek Abdulboqiyev"
	}
	experimentRef := strings.TrimSpace(req.ExperimentReference)

	// The endpoint accepts both report shapes. A templates result also has
	// "target", so it is recognized before the pentest parser.
	var assessment certificate.Assessment
	if certificate.IsTemplatesReport(reportRaw) {
		tr, terr := certificate.ParseTemplatesReport(reportRaw)
		if terr != nil {
			writeCertificateJSONError(w, http.StatusBadRequest, terr.Error())
			return
		}
		counts := tr.Counts()
		risk := report.ScoreForFindings(counts.Critical, counts.High, counts.Medium, counts.Low)
		assessment = certificate.BuildTemplatesAssessment(tr, issuer, s.versionOrDefault(), risk,
			report.GradeForScore(risk), report.VerdictFor(counts.Critical, counts.High, counts.Medium, counts.Low))
	} else {
		parsed, perr := certificate.ParsePentestReport(reportRaw)
		if perr != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error": perr.Error(),
				"hint":  "this endpoint needs the JSON report `Sift pentest --format json` or `Sift templates --json` writes",
			})
			return
		}
		assessment = certificate.BuildAssessment(parsed, issuer, s.versionOrDefault())
	}

	// Permission first: a denied request must leave no trace — no stored
	// certificate, no transparency anchor, no org registration. This check
	// used to run after all of those side effects (and, with the old
	// fail-open checkPermission, could never deny at all).
	if !s.checkPermission(authz.OpCertIssue, "certificate", strings.TrimSpace(req.Organization)) {
		writeCertificateJSONError(w, http.StatusForbidden, "missing permission for certificate issuance")
		return
	}

	if err := certStoreEnsure(); err != nil {
		log.Printf("dashboard: certificate store unavailable: %v", err)
		writeCertificateJSONError(w, http.StatusInternalServerError, "certificate store unavailable")
		return
	}
	kp, created, err := loadDashboardSealingKey()
	if err != nil {
		log.Printf("dashboard: load certificate sealing key: %v", err)
		writeCertificateJSONError(w, http.StatusInternalServerError, "unable to load sealing key")
		return
	}

	a := assessment
	a.SignedAt = certTimestamp()
	// Sign under the store lock: the chain link is part of the signed
	// envelope, so it must be the predecessor the store will actually record.
	storedCert, _, err := certStoreIssueSigned(func(prevHash string) (*certificate.Certificate, error) {
		c, err := certificate.IssueV6Envelope(kp, a, prevHash, experimentRef, certificate.DefaultInstitutional(a, a.Issuer), certificate.Envelope{Organization: strings.TrimSpace(req.Organization)})
		if err != nil {
			return nil, err
		}
		return c, nil
	})
	if err != nil {
		log.Printf("dashboard: store certificate: %v", err)
		writeCertificateJSONError(w, http.StatusInternalServerError, "unable to store certificate")
		return
	}
	cert := storedCert

	// Lifecycle: the certificate is signed and stored; when transparency is
	// enabled it is also appended to the log in the same request, so the
	// stored certificate and its log entry can never disagree.
	tr := s.transparencyConfig()
	anchorIdx := int64(-1)
	if payload, perr := certificate.SignedPayload(cert); perr != nil {
		log.Printf("dashboard: certificate payload: %s", shared.LogSafe(perr.Error()))
	} else if idx, _, did, aerr := tr.Anchor("certificate", cert.CertificateID, payload); aerr != nil {
		log.Printf("dashboard: anchor certificate: %v", aerr)
	} else if did {
		anchorIdx = idx
		if _, _, cerr := tr.Cosign(); cerr != nil {
			log.Printf("dashboard: witness cosign: %v", cerr)
		}
		if b, berr := tr.Bundle(idx); berr != nil {
			log.Printf("dashboard: certificate bundle: %v", berr)
		} else {
			// Response only: the stored certificate stays exactly as signed.
			out := *cert
			out.Transparency = &b
			// v5 signs the seal template, and the transparency provenance is
			// part of the seal: re-rendering the page after attaching a proof
			// that did not exist at signing time would invalidate it. The
			// proof lives in the JSON the verifiers read; older versions keep
			// the historical re-render.
			if out.Version != certificate.VersionV5 && out.Version != certificate.VersionV6 {
				out.HTML = certificate.HTML(&out)
			}
			cert = &out
		}
	}

	orgName := strings.TrimSpace(req.Organization)
	if orgName != "" {
		if _, err := certStoreRegisterOrg(orgName, cert.CertificateID); err != nil {
			log.Printf("dashboard: register org: %v", err)
		}
	}

	// Audit log: record certificate issuance (hash-chained, tamper-evident).
	org := cert.Organization
	if org == "" {
		org = "(default)"
	}
	if err := owaspAudit(authz.Entry{
		Actor:   req.Issuer,
		Action:  authz.OpCertIssue.String(),
		Targets: []string{cert.CertificateID, cert.Assessment.Target},
		Class:   "certificate",
		Allowed: true,
		Reason:  "organization=" + org + " issuer=" + req.Issuer,
	}); err != nil {
		log.Printf("dashboard: audit log append (issue): %v", err)
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Certificate-Key-Created", boolString(created))
	w.Header().Set("X-Certificate-ID", cert.CertificateID)
	if anchorIdx >= 0 {
		w.Header().Set("X-Certificate-Anchored", strconv.FormatInt(anchorIdx, 10))
	}
	if err := json.NewEncoder(w).Encode(cert); err != nil {
		log.Printf("dashboard: encode certificate response: %v", err)
	}
}

func writeCertificateJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": msg})
}

// certificateWithTransparency returns a copy of cert carrying the live
// post-issuance proofs: a transparency bundle when anchored on this
// machine, and the stored signed revocation proof when one exists and
// verifies. It never mutates the store and never creates a log, so
// downloading a certificate is a read.
//
// The revocation attach used to happen only on the transparency-success
// path (and overwrote any embedded proof with the store's, possibly nil):
// with transparency off, /api/certificate/get and HTML downloads served a
// revoked certificate with no proof at all — i.e. still "active". Now the
// proof attaches regardless of transparency, a stored proof replaces the
// embedded one only when it verifies, and the rendered HTML is regenerated
// whenever either proof changed.
func (s *Server) certificateWithTransparency(cert certificate.Certificate) certificate.Certificate {
	changed := false
	if stored := certStoreRevocationProof(cert.CertificateID); stored != nil && stored != cert.Revocation {
		if ok, _ := verifyCertificateRevocation(&cert, stored); ok {
			cert.Revocation = stored
			changed = true
		}
	}
	tr := s.transparencyConfig()
	payload, err := certificate.SignedPayload(&cert)
	if err != nil {
		if changed {
			rerenderAfterProof(&cert)
		}
		return cert
	}
	b, ok, berr := tr.Embed(payload)
	if berr != nil {
		log.Printf("dashboard: certificate transparency embed: %v", berr)
	}
	if ok {
		cert.Transparency = &b
		changed = true
	}
	if changed {
		rerenderAfterProof(&cert)
	}
	return cert
}

// rerenderAfterProof refreshes the page after a post-signature proof was
// attached, except for v5: it signs the seal template and the provenance is
// part of the seal, so rendering a proof that did not exist at signing time
// into the page would invalidate the certificate. The proof still travels in
// the JSON, which is what the verifiers read.
func rerenderAfterProof(cert *certificate.Certificate) {
	if cert.Version != certificate.VersionV5 && cert.Version != certificate.VersionV6 {
		cert.HTML = certificate.HTML(cert)
	}
}

// handleCertificateDownload returns a stored certificate in the requested
// format: json (default), html or pdf.

func (s *Server) handleCertificateRenderPDF(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeCertificateJSONError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	if !sameOrigin(r) {
		writeCertificateJSONError(w, http.StatusForbidden, "cross-origin requests are not allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	var cert certificate.Certificate
	if err := json.NewDecoder(r.Body).Decode(&cert); err != nil {
		writeCertificateJSONError(w, http.StatusBadRequest, "invalid certificate JSON")
		return
	}
	if strings.TrimSpace(cert.CertificateID) == "" {
		writeCertificateJSONError(w, http.StatusBadRequest, "certificate_id is required")
		return
	}
	pdf, err := certToPDF(&cert)
	if err != nil {
		log.Printf("dashboard: render certificate PDF: %v", err)
		writeCertificateJSONError(w, http.StatusInternalServerError, "unable to render certificate PDF")
		return
	}
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", `attachment; filename="`+cert.CertificateID+`.pdf"`)
	_, _ = w.Write(pdf)
}

func (s *Server) handleCertificateDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeCertificateJSONError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	if !sameOrigin(r) {
		writeCertificateJSONError(w, http.StatusForbidden, "cross-origin requests are not allowed")
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/certificate/download/")
	if id == "" || id == r.URL.Path {
		writeCertificateJSONError(w, http.StatusBadRequest, "certificate id required")
		return
	}
	if err := certStoreEnsure(); err != nil {
		log.Printf("dashboard: certificate store unavailable: %v", err)
		writeCertificateJSONError(w, http.StatusInternalServerError, "certificate store unavailable")
		return
	}
	cert, ok := certStoreGet(id)
	if !ok {
		writeCertificateJSONError(w, http.StatusNotFound, "certificate not found")
		return
	}
	cert = s.certificateWithTransparency(cert)
	if cert.IssuerStatement == nil {
		if chain, cerr := loadIssuerChain(); cerr == nil && len(chain) > 0 {
			last := chain[len(chain)-1]
			cert.IssuerStatement = &last
		}
	}

	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "json"
	}
	switch format {
	case "html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+cert.CertificateID+`.html"`)
		_, _ = w.Write([]byte(cert.HTML))
		return
	case "pdf":
		pdf, err := certToPDF(&cert)
		if err != nil {
			log.Printf("dashboard: render certificate PDF: %v", err)
			writeCertificateJSONError(w, http.StatusInternalServerError, "unable to render certificate PDF")
			return
		}
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Disposition", `attachment; filename="`+cert.CertificateID+`.pdf"`)
		_, _ = w.Write(pdf)
		return
	case "json":
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="`+cert.CertificateID+`.json"`)
		_ = json.NewEncoder(w).Encode(cert)
	case "bundle":
		// One-click evidence: the A4 PDF, the certificate JSON, the W3C
		// credential and the X.509 attestation in a single zip.
		pdf, err := certToPDF(&cert)
		if err != nil {
			log.Printf("dashboard: render certificate PDF: %v", err)
			writeCertificateJSONError(w, http.StatusInternalServerError, "unable to render certificate PDF")
			return
		}
		kp, _ := loadDashboardSigningKeyForPublicHex(cert.PublicKey)
		if kp == nil {
			writeCertificateJSONError(w, http.StatusConflict, "the issuer key for this certificate is not available: cannot export the W3C credential")
			return
		}
		vc, err := certificate.ExportW3CVC(&cert, kp)
		if err != nil {
			writeCertificateJSONError(w, http.StatusInternalServerError, "unable to export the W3C credential: "+err.Error())
			return
		}
		pemBytes, err := certificate.ExportX509PEM(&cert)
		if err != nil {
			writeCertificateJSONError(w, http.StatusInternalServerError, "unable to export the X.509 attestation")
			return
		}
		vcJSON, err := json.MarshalIndent(vc, "", "  ")
		if err != nil {
			writeCertificateJSONError(w, http.StatusInternalServerError, "unable to encode the credential")
			return
		}
		st := dashboardCertificateRevocationStatus(cert)
		zipBytes, err := certificate.BuildEvidenceBundle(certificate.EvidenceBundleInput{
			Certificate: &cert,
			PDF:         pdf,
			VCJSON:      vcJSON,
			X509PEM:     pemBytes,
			Status:      st.Status,
			RevokedAt:   st.RevokedAt,
			Reason:      st.Reason,
		})
		if err != nil {
			log.Printf("dashboard: build evidence bundle: %v", err)
			writeCertificateJSONError(w, http.StatusInternalServerError, "unable to build the evidence bundle")
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", `attachment; filename="`+cert.CertificateID+`-evidence.zip"`)
		_, _ = w.Write(zipBytes)
	default:
		writeCertificateJSONError(w, http.StatusBadRequest, "format must be json, html, pdf, or bundle")
	}
}

// handleCertificateVerify verifies a submitted certificate JSON and returns the
// verification result plus chain-integrity information.
func (s *Server) handleCertificateVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeCertificateJSONError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	if !sameOrigin(r) {
		writeCertificateJSONError(w, http.StatusForbidden, "cross-origin requests are not allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxCertificateBody)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		log.Printf("dashboard: read certificate verify body: %v", err)
		writeCertificateJSONError(w, http.StatusBadRequest, "unable to read request body")
		return
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		writeCertificateJSONError(w, http.StatusBadRequest, "empty body — upload a signed certificate JSON or PDF")
		return
	}

	var cert *certificate.Certificate
	switch {
	case bytes.HasPrefix(trimmed, []byte("%PDF")):
		res, perr := certificate.VerifyPDF(raw, nil, false)
		if perr != nil {
			err = perr
		} else {
			cert = res.Certificate
		}
	case len(trimmed) > 0 && trimmed[0] == '<':
		js := certificate.ExtractEmbeddedJSON(raw)
		if len(js) == 0 {
			writeCertificateJSONError(w, http.StatusBadRequest, "HTML is a rendered view. This HTML does not contain an embedded signed certificate. Upload the signed certificate JSON or PDF (or a newer Sift HTML certificate).")
			return
		}
		cert, err = certificate.VerifyBytes(js)
		if err == nil {
			// Same rule as the CLI: the visible page must be the signed one.
			err = certificate.VerifyEmbeddedPage(string(raw), cert)
		}
	default:
		cert, err = certificate.VerifyBytes(raw)
	}
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"valid":  false,
			"reason": err.Error(),
		})
		return
	}

	if err := certStoreEnsure(); err != nil {
		log.Printf("dashboard: certificate store unavailable: %v", err)
		writeCertificateJSONError(w, http.StatusInternalServerError, "certificate store unavailable")
		return
	}
	chainBreak := certStoreVerifyChain()
	chainIntact := chainBreak == -1

	// Revocation check: even a validly-signed certificate must fail if revoked.
	// The shared status helper tries the embedded and stored proofs
	// independently (an invalid embedded proof must not mask a valid
	// stored one) and falls back to the local store mark.
	revStatus := dashboardCertificateRevocationStatus(*cert)
	revoked := revStatus.Revoked
	revocationReason := revStatus.Reason
	if revStatus.ProofError != "" && !revStatus.ProofVerified {
		log.Printf("dashboard: revocation proof ignored: %s", shared.LogSafe(revStatus.ProofError))
	}

	resp := map[string]interface{}{
		"valid":                     true && !revoked,
		"revoked":                   revoked,
		"status":                    revStatus.Status,
		"expired":                   revStatus.Expired,
		"revocation_logged":         revStatus.Logged,
		"revocation_proof_verified": revStatus.ProofVerified,
		"certificate_id":            cert.CertificateID,
		"target":                    cert.Assessment.Target,
		"grade":                     cert.DisplayGrade(),
		"verdict":                   cert.Assessment.Verdict,
		"risk_score":                cert.Assessment.RiskScore,
		"signed_at":                 cert.SignedAt,
		"experiment_reference":      cert.ExperimentReference,
		"previous_certificate_hash": cert.PreviousCertificateHash,
		"document_sha":              cert.Assessment.DocumentSHA,
		"version":                   cert.Version,
		"chain_intact":              chainIntact,
		"findings_count":            len(cert.Assessment.Findings),
		"covered":                   cert.Assessment.Covered,
	}
	if revStatus.ProofError != "" && !revStatus.ProofVerified {
		resp["revocation_error"] = revStatus.ProofError
	}
	if revStatus.RevokedAt != "" {
		resp["revoked_at"] = revStatus.RevokedAt
	}
	if revStatus.ExpiresAt != "" {
		resp["expires_at"] = revStatus.ExpiresAt
	}
	// Transparency: a valid signature is not enough when a log exists or the
	// operator requires one. Check never creates a log as a side effect.
	tr := s.transparencyConfig()
	var st transparency.Status
	if payload, perr := certificate.SignedPayload(cert); perr != nil {
		log.Printf("dashboard: certificate payload: %v", perr)
	} else if cert.Transparency != nil {
		st = transparency.Status{Present: true, Anchored: true, Index: cert.Transparency.LeafIndex, TreeSize: cert.Transparency.TreeHead.TreeSize}
		if berr := translog.VerifyBundle(*cert.Transparency, payload, nil, nil, false); berr != nil {
			log.Printf("dashboard: embedded bundle: %s", shared.LogSafe(berr.Error()))
		} else {
			st.Verified = true
		}
	} else if trs, terr := tr.Check(payload); terr != nil {
		log.Printf("dashboard: transparency check: %v", terr)
	} else {
		st = trs
	}
	if st.Present || tr.Enabled || tr.Require {
		resp["transparency"] = map[string]interface{}{
			"present":   st.Present,
			"anchored":  st.Anchored,
			"verified":  st.Verified,
			"index":     st.Index,
			"tree_size": st.TreeSize,
			"required":  tr.Require,
			"status":    st.Describe(),
		}
	}
	if tr.Require && !tr.OK(st) && !revoked {
		resp["valid"] = false
		resp["reason"] = "certificate is not anchored in the transparency log (required)"
	}
	if revoked {
		resp["reason"] = revocationReason
	}

	// Issuer identity: when a statement is published, report whether this
	// certificate's key is still explained by it. The browser re-checks the
	// statement's signature independently.
	if chain, cerr := loadIssuerChain(); cerr == nil && len(chain) > 0 {
		at := time.Now()
		if cert.SignedAt != "" {
			if ts, terr := time.Parse(time.RFC3339, cert.SignedAt); terr == nil {
				at = ts
			}
		}
		last := chain[len(chain)-1]
		resp["issuer_statement"] = last
		resp["issuer_verified"] = issuer.KeyUsable(chain, cert.PublicKey, at)
		resp["issuer_sequence"] = last.Sequence
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// handleCertificateRevoke marks a certificate as revoked. Revoked certificates
// fail verification even if their signature is valid. Body: {"certificate_id": "...", "reason": "..."}
func (s *Server) handleCertificateRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeCertificateJSONError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	if !sameOrigin(r) {
		writeCertificateJSONError(w, http.StatusForbidden, "cross-origin requests are not allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxCertificateBody)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeCertificateJSONError(w, http.StatusBadRequest, "unable to read request body")
		return
	}
	var req struct {
		CertificateID string `json:"certificate_id"`
		Reason        string `json:"reason,omitempty"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeCertificateJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	req.CertificateID = strings.TrimSpace(req.CertificateID)
	if req.CertificateID == "" {
		writeCertificateJSONError(w, http.StatusBadRequest, "certificate_id is required")
		return
	}
	if !s.checkPermission(authz.OpCertRevoke, "certificate", "") {
		writeCertificateJSONError(w, http.StatusForbidden, "missing permission for certificate revocation")
		return
	}
	if err := certStoreEnsure(); err != nil {
		log.Printf("dashboard: certificate store unavailable: %v", err)
		writeCertificateJSONError(w, http.StatusInternalServerError, "certificate store unavailable")
		return
	}
	cert, ok := certStoreGet(req.CertificateID)
	if !ok {
		writeCertificateJSONError(w, http.StatusNotFound, "certificate not found")
		return
	}
	revoked, err := certStoreRevoke(req.CertificateID, req.Reason)
	if err != nil {
		log.Printf("dashboard: revocation store error: %v", err)
		writeCertificateJSONError(w, http.StatusInternalServerError, "revocation store error")
		return
	}
	if !revoked {
		writeCertificateJSONError(w, http.StatusConflict, "certificate already revoked")
		return
	}
	// Sign a portable revocation statement with the issuer key and anchor it,
	// so the revocation travels inside downloaded certificates. The key is
	// resolved by the certificate's own signer — current key or the key
	// archived at rotation — otherwise pre-rotation certificates could
	// never carry a signed proof (see loadDashboardSigningKeyForPublicHex).
	logged := false
	signed := false
	revokedAt := certStoreRevocationSnapshot(req.CertificateID).RevokedAt
	if kp, found := loadDashboardSigningKeyForPublicHex(cert.PublicKey); !found {
		log.Printf("dashboard: revocation not signed: no current or archived issuer key for certificate %s", shared.LogSafe(req.CertificateID))
	} else if payload, perr := certificate.SignedPayload(&cert); perr != nil {
		log.Printf("dashboard: revocation payload: %v", perr)
	} else if stmt, serr := revocation.Sign(kp, "certificate", req.CertificateID, payload, req.Reason, time.Now()); serr != nil {
		log.Printf("dashboard: sign revocation: %v", serr)
	} else {
		p := revocation.Proof{Statement: stmt}
		tr := s.transparencyConfig()
		if tr.Enabled {
			if idx, _, did, aerr := tr.Anchor("revocation", req.CertificateID, stmt.Marshal()); aerr != nil {
				log.Printf("dashboard: anchor revocation: %v", aerr)
			} else if did {
				if _, _, cerr := tr.Cosign(); cerr != nil {
					log.Printf("dashboard: witness cosign: %v", cerr)
				}
				if b, berr := tr.Bundle(idx); berr != nil {
					log.Printf("dashboard: revocation bundle: %v", berr)
				} else {
					p.Bundle = &b
				}
			}
		}
		if serr := certStoreStoreRevocation(req.CertificateID, &p); serr != nil {
			log.Printf("dashboard: store revocation proof: %v", serr)
		} else {
			signed = true
			logged = p.Logged()
			revokedAt = stmt.RevokedAt
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":                true,
		"revoked":           true,
		"status":            "revoked",
		"certificate_id":    req.CertificateID,
		"reason":            req.Reason,
		"revoked_at":        revokedAt,
		"revocation_signed": signed,
		"revocation_logged": logged,
	})

	// Audit log: record certificate revocation (hash-chained, tamper-evident).
	if err := owaspAudit(authz.Entry{
		Actor:   "dashboard",
		Action:  authz.OpCertRevoke.String(),
		Targets: []string{req.CertificateID},
		Class:   "certificate",
		Allowed: true,
		Reason:  "revoked; reason=" + req.Reason,
	}); err != nil {
		log.Printf("dashboard: audit log append (revoke): %v", err)
	}
}

// handleCertificateHistory returns the list of issued certificates (newest
// first) as lightweight summaries.
func (s *Server) handleCertificateGet(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeCertificateJSONError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	if !sameOrigin(r) {
		writeCertificateJSONError(w, http.StatusForbidden, "cross-origin requests are not allowed")
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		writeCertificateJSONError(w, http.StatusBadRequest, "id is required")
		return
	}
	if err := certStoreEnsure(); err != nil {
		log.Printf("dashboard: certificate store unavailable: %v", err)
		writeCertificateJSONError(w, http.StatusInternalServerError, "certificate store unavailable")
		return
	}
	cert, ok := certStoreGet(id)
	if !ok {
		writeCertificateJSONError(w, http.StatusNotFound, "certificate not found")
		return
	}
	cert = s.certificateWithTransparency(cert)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(cert)
}

func (s *Server) handleCertificateHistory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeCertificateJSONError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	if !sameOrigin(r) {
		writeCertificateJSONError(w, http.StatusForbidden, "cross-origin requests are not allowed")
		return
	}
	if err := certStoreEnsure(); err != nil {
		log.Printf("dashboard: certificate store unavailable: %v", err)
		writeCertificateJSONError(w, http.StatusInternalServerError, "certificate store unavailable")
		return
	}
	summaries := certStoreSummaries()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"certificates": summaries,
		"count":        len(summaries),
	})
}

// certToPDF renders a certificate to PDF bytes.
//
// It delegates to certificate.RenderPDF, the same printer the CLI uses, so a
// PDF downloaded from the dashboard is the sealed document the verifier
// recomputes. This used to draw its own lines and never embed the certificate,
// which produced a file `sift certificate` rejected with "no envelope" — a
// download that looked like a certificate but could not be verified.
func certToPDF(c *certificate.Certificate) ([]byte, error) {
	return certificate.RenderPDF(c)
}

func boolString(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

// verifyCertificateRevocation checks a signed revocation proof against the
// certificate's own issuer key. It returns (true, reason) only when the proof
// matches this certificate and verifies.
func verifyCertificateRevocation(cert *certificate.Certificate, p *revocation.Proof) (bool, string) {
	payload, err := certificate.SignedPayload(cert)
	if err != nil {
		return false, err.Error()
	}
	pub, err := hex.DecodeString(cert.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return false, "certificate signer key is malformed"
	}
	if err := p.Verify("certificate", cert.CertificateID, payload, ed25519.PublicKey(pub), nil, nil); err != nil {
		return false, err.Error()
	}
	reason := p.Statement.Reason
	if reason == "" {
		reason = "certificate has been revoked"
	}
	return true, reason
}

// certificateRevocationStatus is the dashboard's live view of one
// certificate's revocation state. The stored certificate JSON is frozen at
// issuance, so every surface that shows "is this still valid?" must derive
// the answer from the revocation store (and verify any signed proof), not
// from the artifact alone.
type certificateRevocationStatus struct {
	Revoked       bool
	Status        string // "active" | "revoked" | "expired" | "expiring"
	Expired       bool
	ExpiringSoon  bool
	ExpiresAt     string
	Reason        string
	RevokedAt     string
	Logged        bool
	ProofVerified bool
	ProofError    string
	Source        string // local_store | signed_proof | ""
}

// dashboardCertificateRevocationStatus resolves the live status of a stored
// certificate: the local revocation mark is authoritative inside this
// dashboard, and a signed proof (embedded or stored) counts only after it
// verifies against the certificate's own signer — the same rule the verify
// endpoint applies, centralised so history/latest/timeline cannot drift
// from it.
func dashboardCertificateRevocationStatus(cert certificate.Certificate) certificateRevocationStatus {
	snap := certStoreRevocationSnapshot(cert.CertificateID)
	st := certificateRevocationStatus{
		Status:    "active",
		Reason:    snap.Reason,
		RevokedAt: snap.RevokedAt,
	}
	if snap.LocalRevoked {
		st.Revoked = true
		st.Status = "revoked"
		st.Source = "local_store"
	}
	candidates := []*revocation.Proof{cert.Revocation, snap.Proof}
	for i, p := range candidates {
		if p == nil {
			continue
		}
		if i == 1 && candidates[0] == p {
			continue // same proof as the embedded one; already tried
		}
		if ok, reason := verifyCertificateRevocation(&cert, p); ok {
			st.Revoked = true
			st.Status = "revoked"
			st.ProofVerified = true
			st.Source = "signed_proof"
			st.Logged = p.Logged()
			st.ProofError = ""
			if p.Statement.Reason != "" {
				st.Reason = p.Statement.Reason
			} else if reason != "" {
				st.Reason = reason
			}
			if p.Statement.RevokedAt != "" {
				st.RevokedAt = p.Statement.RevokedAt
			}
			break
		} else if st.ProofError == "" {
			st.ProofError = reason
		}
	}
	if st.Revoked && st.Reason == "" {
		st.Reason = "certificate has been revoked"
	}
	// Validity is signed but was never enforced or shown: an artifact older
	// than its validity period is reported as expired, so a reader knows the
	// claim is out of its trust window even offline, when no revocation source
	// is reachable. Revocation wins over expiry.
	if expires, err := cert.ValidityEndsAt(); err == nil {
		st.ExpiresAt = expires.UTC().Format(time.RFC3339)
		if !st.Revoked && time.Now().After(expires) {
			st.Expired = true
			st.Status = "expired"
		} else if !st.Revoked && time.Until(expires) <= certificate.ExpiringSoonWindow {
			// <= 7 days: the certificate is still valid but the registry
			// must warn before it silently dies.
			st.ExpiringSoon = true
			st.Status = "expiring"
		}
	}
	return st
}

// dashboardRevocationStatusByID is the ID-only fallback used when the
// artifact itself is not in the certificate store (e.g. the latest-pentest
// pointer after a store reset): the local mark/proof presence still
// answers, without a cryptographic check against a payload we do not have.
func dashboardRevocationStatusByID(id string) certificateRevocationStatus {
	snap := certStoreRevocationSnapshot(id)
	st := certificateRevocationStatus{
		Status:    "active",
		Reason:    snap.Reason,
		RevokedAt: snap.RevokedAt,
	}
	if snap.LocalRevoked || snap.Proof != nil {
		st.Revoked = true
		st.Status = "revoked"
		st.Source = "local_store"
		if snap.Proof != nil {
			st.Logged = snap.Proof.Logged()
		}
		if st.Reason == "" {
			st.Reason = "certificate has been revoked"
		}
	}
	return st
}
