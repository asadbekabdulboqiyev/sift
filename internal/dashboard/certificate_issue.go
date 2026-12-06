package dashboard

// Certificate issuing, download, verify and history from the browser.
//
// The dashboard reuses the CLI's code path — certificate.ParsePentestReport,
// certificate.BuildAssessment and certificate.Issue — so a certificate produced
// in the browser and one produced in a shell are the same document, sealed the
// same way, and verify identically.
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
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
	"github.com/asadbekabdulboqiyev/sift/internal/issuer"
	"github.com/asadbekabdulboqiyev/sift/internal/revocation"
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

	report, err := certificate.ParsePentestReport(reportRaw)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error": err.Error(),
			"hint":  "this endpoint needs the JSON report `Sift pentest --format json` writes",
		})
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

	a := certificate.BuildAssessment(report, issuer, s.versionOrDefault())
	a.SignedAt = certTimestamp()
	// Sign under the store lock: the chain link is part of the signed
	// envelope, so it must be the predecessor the store will actually record.
	storedCert, _, err := certStoreIssueSigned(func(prevHash string) (*certificate.Certificate, error) {
		c, err := certificate.Issue(kp, a, prevHash, experimentRef)
		if err != nil {
			return nil, err
		}
		c.VerifyURL = verifyURLFromRequest(r, c.CertificateID)
		c.HTML = certificate.HTML(c)
		c.Organization = strings.TrimSpace(req.Organization)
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
		log.Printf("dashboard: certificate payload: %v", perr)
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
			out.HTML = certificate.HTML(&out)
			cert = &out
		}
	}

	orgName := strings.TrimSpace(req.Organization)
	if orgName != "" {
		if _, err := certStoreRegisterOrg(orgName, cert.CertificateID); err != nil {
			log.Printf("dashboard: register org: %v", err)
		}
	}

	// Permission check: certificate issuance requires PermRun
	if !s.checkPermission(authz.OpCertIssue, "certificate", orgName) {
		writeCertificateJSONError(w, http.StatusForbidden, "missing PermRun permission for certificate issuance")
		return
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

func verifyURLFromRequest(r *http.Request, certID string) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if xf := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); xf != "" {
		parts := strings.Split(xf, ",")
		if len(parts) > 0 && strings.TrimSpace(parts[0]) != "" {
			scheme = strings.TrimSpace(parts[0])
		}
	}
	host := strings.TrimSpace(r.Host)
	if host == "" {
		host = "127.0.0.1:8787"
	}
	return scheme + "://" + host + "/verify?id=" + url.QueryEscape(strings.TrimSpace(certID))
}

func writeCertificateJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": msg})
}

// certificateWithTransparency returns a copy of cert carrying an embedded
// transparency bundle when it is anchored on this machine. It never mutates
// the store and never creates a log, so downloading a certificate is a read.
func (s *Server) certificateWithTransparency(cert certificate.Certificate) certificate.Certificate {
	tr := s.transparencyConfig()
	payload, err := certificate.SignedPayload(&cert)
	if err != nil {
		return cert
	}
	b, ok, err := tr.Embed(payload)
	if err != nil || !ok {
		return cert
	}
	cert.Transparency = &b
	cert.Revocation = certStoreRevocationProof(cert.CertificateID)
	cert.HTML = certificate.HTML(&cert)
	return cert
}

// handleCertificateDownload returns a stored certificate in the requested
// format: json (default), html or pdf.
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
	// A revocation can happen long after issuance, so the stored proof (not
	// just whatever was attached at signing time) travels with every download.
	if cert.Revocation == nil {
		cert.Revocation = certStoreRevocationProof(cert.CertificateID)
	}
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
	default:
		writeCertificateJSONError(w, http.StatusBadRequest, "format must be json, html, or pdf")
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
	// A signed proof is authoritative; the local store is the fallback.
	revoked := certStoreIsRevoked(cert.CertificateID)
	revocationReason := ""
	if p := cert.Revocation; p != nil {
		if ok, reason := verifyCertificateRevocation(cert, p); ok {
			revoked = true
			revocationReason = reason
		} else {
			log.Printf("dashboard: embedded revocation proof ignored: %s", reason)
		}
	} else if p := certStoreRevocationProof(cert.CertificateID); p != nil {
		if ok, reason := verifyCertificateRevocation(cert, p); ok {
			revoked = true
			revocationReason = reason
		}
	}
	if revoked && revocationReason == "" {
		revocationReason = "certificate has been revoked"
	}

	resp := map[string]interface{}{
		"valid":                     true && !revoked,
		"revoked":                   revoked,
		"certificate_id":            cert.CertificateID,
		"target":                    cert.Assessment.Target,
		"grade":                     cert.Assessment.Grade,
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
	// Transparency: a valid signature is not enough when a log exists or the
	// operator requires one. Check never creates a log as a side effect.
	tr := s.transparencyConfig()
	var st transparency.Status
	if payload, perr := certificate.SignedPayload(cert); perr != nil {
		log.Printf("dashboard: certificate payload: %v", perr)
	} else if cert.Transparency != nil {
		st = transparency.Status{Present: true, Anchored: true, Index: cert.Transparency.LeafIndex, TreeSize: cert.Transparency.TreeHead.TreeSize}
		if berr := translog.VerifyBundle(*cert.Transparency, payload, nil, nil, false); berr != nil {
			log.Printf("dashboard: embedded bundle: %v", berr)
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
	revoked, err := certStoreRevoke(req.CertificateID, req.Reason)
	if err != nil {
		writeCertificateJSONError(w, http.StatusInternalServerError, "revocation store error: "+err.Error())
		return
	}
	if !revoked {
		writeCertificateJSONError(w, http.StatusConflict, "certificate already revoked or unknown")
		return
	}
	// Sign a portable revocation statement with the issuer key and anchor it,
	// so the revocation travels inside downloaded certificates.
	logged := false
	if cert, ok := certStoreGet(req.CertificateID); ok {
		if kp, _, kerr := loadDashboardSealingKey(); kerr != nil {
			log.Printf("dashboard: revocation key: %v", kerr)
		} else if hex.EncodeToString(kp.Public) != cert.PublicKey {
			log.Printf("dashboard: revocation not signed: stored certificate was issued by another key")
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
				logged = p.Logged()
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":                true,
		"revoked":           true,
		"certificate_id":    req.CertificateID,
		"reason":            req.Reason,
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
