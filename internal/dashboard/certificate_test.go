package dashboard

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
)

// resetCertStoreForTest gives the test its own home and an empty certificate
// store.
//
// The home matters. Without it the store points at $SIFT_HOME, or at
// ~/.Sift when that is unset — so running the test suite on a
// developer machine appended a couple of hundred throwaway certificates for
// "https://example.com" to the real certificate history, and on a CI runner,
// where ~/.Sift does not exist, every issue returned 500 and the
// whole suite failed.
//
// The store path is only assigned inside a sync.Once that tests cannot reset,
// so it is assigned here as well.
func resetCertStoreForTest(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("SIFT_HOME", home)

	certStoreMu.Lock()
	defer certStoreMu.Unlock()
	certStore = nil
	certStoreByID = make(map[string]certificate.Certificate)
	certStoreHash = nil
	certStoreErr = nil
	certStorePath = filepath.Join(home, "certificates.jsonl")
	return home
}

func pentestReportJSON() map[string]any {
	return map[string]any{
		"target":     "https://example.com",
		"started_at": "2026-11-07T08:00:00Z",
		"duration":   60000000000, // 1m
		"risk_score": 12,
		"grade":      "B",
		"verdict":    "PASS",
		"critical":   0,
		"high":       0,
		"medium":     0,
		"low":        0,
		"info_count": 0,
		"owasp_pass": 0,
	}
}

func issueCertificateRequest(t *testing.T, report map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(map[string]any{"report": report, "issuer": "test-issuer"})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/certificate/issue", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	(&Server{}).handleCertificateIssue(w, req)
	return w
}

func TestCertificateIssueMethodNotAllowed(t *testing.T) {
	resetCertStoreForTest(t)
	req := httptest.NewRequest(http.MethodGet, "/api/certificate/issue", nil)
	w := httptest.NewRecorder()
	(&Server{}).handleCertificateIssue(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("issue = %d, want 405", w.Code)
	}
}

func TestCertificateIssueCrossOriginRejected(t *testing.T) {
	resetCertStoreForTest(t)
	body, _ := json.Marshal(pentestReportJSON())
	req := httptest.NewRequest(http.MethodPost, "/api/certificate/issue", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://evil.example")
	w := httptest.NewRecorder()
	(&Server{}).handleCertificateIssue(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("cross-origin issue = %d, want 403", w.Code)
	}
}

func TestCertificateIssueEmptyBodyRejected(t *testing.T) {
	resetCertStoreForTest(t)
	req := httptest.NewRequest(http.MethodPost, "/api/certificate/issue", nil)
	w := httptest.NewRecorder()
	(&Server{}).handleCertificateIssue(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("empty body = %d, want 400", w.Code)
	}
}

func TestCertificateIssueInvalidJSONRejected(t *testing.T) {
	resetCertStoreForTest(t)
	req := httptest.NewRequest(http.MethodPost, "/api/certificate/issue", strings.NewReader(`not json`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	(&Server{}).handleCertificateIssue(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid json = %d, want 400", w.Code)
	}
}

func TestCertificateIssueReportWithoutTargetRejected(t *testing.T) {
	resetCertStoreForTest(t)
	w := issueCertificateRequest(t, map[string]any{"risk_score": 5})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("report without target = %d, want 400: %s", w.Code, w.Body.String())
	}
}

func TestCertificateIssueProducesSignedCertificate(t *testing.T) {
	resetCertStoreForTest(t)
	t.Setenv("SIFT_HOME", t.TempDir())

	w := issueCertificateRequest(t, pentestReportJSON())
	if w.Code != http.StatusOK {
		t.Fatalf("issue = %d, want 200: %s", w.Code, w.Body.String())
	}
	var cert certificate.Certificate
	if err := json.Unmarshal(w.Body.Bytes(), &cert); err != nil {
		t.Fatalf("decode cert: %v", err)
	}
	if cert.CertificateID == "" {
		t.Fatalf("no certificate_id in response: %s", w.Body.String())
	}
	if cert.Assessment.Target != "https://example.com" {
		t.Errorf("target = %q", cert.Assessment.Target)
	}
	if cert.Assessment.Issuer != "test-issuer" {
		t.Errorf("issuer = %q", cert.Assessment.Issuer)
	}
	if cert.Signature == "" || cert.PublicKey == "" {
		t.Errorf("seal missing: %+v", cert)
	}
	if cert.Version != certificate.VersionV2 {
		t.Errorf("version = %q, want %q", cert.Version, certificate.VersionV2)
	}

	if got := w.Header().Get("X-Certificate-ID"); got != cert.CertificateID {
		t.Errorf("X-Certificate-ID = %q, want %q", got, cert.CertificateID)
	}
	if got := w.Header().Get("X-Certificate-Key-Created"); got != "true" {
		t.Errorf("X-Certificate-Key-Created = %q, want true", got)
	}
}

func TestCertificateDownloadUnknownIDNotFound(t *testing.T) {
	resetCertStoreForTest(t)
	req := httptest.NewRequest(http.MethodGet, "/api/certificate/download/does-not-exist", nil)
	w := httptest.NewRecorder()
	(&Server{}).handleCertificateDownload(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("unknown cert = %d, want 404", w.Code)
	}
}

func TestCertificateDownloadInvalidFormat(t *testing.T) {
	resetCertStoreForTest(t)
	t.Setenv("SIFT_HOME", t.TempDir())
	w := issueCertificateRequest(t, pentestReportJSON())
	if w.Code != http.StatusOK {
		t.Fatalf("issue = %d: %s", w.Code, w.Body.String())
	}
	var cert certificate.Certificate
	if err := json.Unmarshal(w.Body.Bytes(), &cert); err != nil {
		t.Fatalf("decode: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/certificate/download/"+cert.CertificateID+"?format=exe", nil)
	w = httptest.NewRecorder()
	(&Server{}).handleCertificateDownload(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid format = %d, want 400: %s", w.Code, w.Body.String())
	}
}

func TestCertificateDownloadFormats(t *testing.T) {
	resetCertStoreForTest(t)
	t.Setenv("SIFT_HOME", t.TempDir())
	w := issueCertificateRequest(t, pentestReportJSON())
	if w.Code != http.StatusOK {
		t.Fatalf("issue = %d: %s", w.Code, w.Body.String())
	}
	var cert certificate.Certificate
	if err := json.Unmarshal(w.Body.Bytes(), &cert); err != nil {
		t.Fatalf("decode: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/certificate/download/"+cert.CertificateID+"?format=html", nil)
	w = httptest.NewRecorder()
	(&Server{}).handleCertificateDownload(w, req)
	if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("html = %d %s", w.Code, w.Header().Get("Content-Type"))
	}
	body := w.Body.String()
	if !strings.Contains(body, "Security Assessment Certificate") {
		t.Error("html body must contain the document title")
	}
	if !strings.Contains(body, cert.Assessment.Grade) || !strings.Contains(body, cert.Assessment.Verdict) {
		t.Errorf("html body must contain grade/verdict: %s", body)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/certificate/download/"+cert.CertificateID+"?format=pdf", nil)
	w = httptest.NewRecorder()
	(&Server{}).handleCertificateDownload(w, req)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/pdf" {
		t.Fatalf("pdf = %d %s", w.Code, w.Header().Get("Content-Type"))
	}
	if len(w.Body.Bytes()) == 0 {
		t.Fatal("pdf body empty")
	}
	// The download must be the sealed document, not a lookalike: the same
	// verifier the CLI runs has to accept it. A PDF that only draws the right
	// words would pass a text check and still be unverifiable, which is the
	// defect this guards against.
	pdfRes, err := certificate.VerifyPDF(w.Body.Bytes(), nil, false)
	if err != nil {
		t.Fatalf("dashboard pdf does not verify: %v", err)
	}
	if !pdfRes.ObjectsMatchCertificate || !pdfRes.RenderingMatchesCertificate {
		t.Fatalf("dashboard pdf not bound to certificate: objects=%v rendering=%v",
			pdfRes.ObjectsMatchCertificate, pdfRes.RenderingMatchesCertificate)
	}
	if pdfRes.Certificate == nil || pdfRes.Certificate.CertificateID != cert.CertificateID {
		t.Fatalf("dashboard pdf carries a different certificate")
	}

	req = httptest.NewRequest(http.MethodGet, "/api/certificate/download/"+cert.CertificateID, nil)
	w = httptest.NewRecorder()
	(&Server{}).handleCertificateDownload(w, req)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("json = %d %s", w.Code, w.Header().Get("Content-Type"))
	}
	if !strings.Contains(w.Header().Get("Content-Disposition"), ".json") {
		t.Errorf("disposition = %q", w.Header().Get("Content-Disposition"))
	}
	var got certificate.Certificate
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.CertificateID != cert.CertificateID {
		t.Fatalf("json roundtrip: %v %s", err, w.Body.String())
	}
}

func TestCertificateVerifyRejectsInvalidCertificate(t *testing.T) {
	resetCertStoreForTest(t)
	body, _ := json.Marshal(pentestReportJSON()) // a report, not a certificate
	req := httptest.NewRequest(http.MethodPost, "/api/certificate/verify", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	(&Server{}).handleCertificateVerify(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("verify invalid = %d, want 400", w.Code)
	}
	var resp struct {
		Valid  bool   `json:"valid"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Valid {
		t.Error("invalid certificate must be reported invalid")
	}
}

func TestCertificateVerifyAcceptsIssuedCertificate(t *testing.T) {
	resetCertStoreForTest(t)
	t.Setenv("SIFT_HOME", t.TempDir())
	w := issueCertificateRequest(t, pentestReportJSON())
	if w.Code != http.StatusOK {
		t.Fatalf("issue = %d: %s", w.Code, w.Body.String())
	}
	var cert certificate.Certificate
	if err := json.Unmarshal(w.Body.Bytes(), &cert); err != nil {
		t.Fatalf("decode: %v", err)
	}
	certBytes, err := json.Marshal(cert)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/certificate/verify", bytes.NewReader(certBytes))
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	(&Server{}).handleCertificateVerify(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("verify valid = %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		Valid         bool   `json:"valid"`
		CertificateID string `json:"certificate_id"`
		ChainIntact   bool   `json:"chain_intact"`
		FindingsCount int    `json:"findings_count"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !resp.Valid {
		t.Fatalf("valid certificate rejected: %s", w.Body.String())
	}
	if resp.CertificateID != cert.CertificateID {
		t.Errorf("certificate_id = %q, want %q", resp.CertificateID, cert.CertificateID)
	}
	if !resp.ChainIntact {
		t.Error("single-certificate chain must be intact")
	}
	if resp.FindingsCount != 0 {
		t.Errorf("findings_count = %d, want 0", resp.FindingsCount)
	}
}

func TestCertificateVerifyRejectsTamperedBody(t *testing.T) {
	resetCertStoreForTest(t)
	t.Setenv("SIFT_HOME", t.TempDir())
	w := issueCertificateRequest(t, pentestReportJSON())
	if w.Code != http.StatusOK {
		t.Fatalf("issue = %d: %s", w.Code, w.Body.String())
	}
	var cert certificate.Certificate
	if err := json.Unmarshal(w.Body.Bytes(), &cert); err != nil {
		t.Fatalf("decode: %v", err)
	}
	cert.Assessment.RiskScore = 99
	certBytes, err := json.Marshal(cert)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/certificate/verify", bytes.NewReader(certBytes))
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	(&Server{}).handleCertificateVerify(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("verify tampered = %d, want 400: %s", w.Code, w.Body.String())
	}
	var resp struct {
		Valid  bool   `json:"valid"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Valid {
		t.Error("tampered certificate must not verify")
	}
}

func TestCertificateHistory(t *testing.T) {
	resetCertStoreForTest(t)
	t.Setenv("SIFT_HOME", t.TempDir())
	if w := issueCertificateRequest(t, pentestReportJSON()); w.Code != http.StatusOK {
		t.Fatalf("issue = %d: %s", w.Code, w.Body.String())
	}

	req := httptest.NewRequest(http.MethodGet, "/api/certificate/history", nil)
	w := httptest.NewRecorder()
	(&Server{}).handleCertificateHistory(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("history = %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		Certificates []certificate.Certificate `json:"certificates"`
		Count        int                       `json:"count"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Count != 1 || len(resp.Certificates) != 1 {
		t.Errorf("history = %+v, want one certificate", resp)
	}
}

// TestCertificateIssueErrorResponsesAreGeneric pins the response text on the
// certificate-issue error paths that are reachable without host-specific
// failures. Internal errors are logged server-side and returned as fixed
// messages; these bodies must never carry raw error text or filesystem paths.
func TestCertificateIssueErrorResponsesAreGeneric(t *testing.T) {
	t.Setenv("SIFT_HOME", t.TempDir())

	cases := []struct {
		name       string
		body       string
		wantStatus int
		wantText   string
	}{
		{"empty body", "", http.StatusBadRequest, "empty body — drop a pentest report JSON"},
		{"malformed json", "{not json", http.StatusBadRequest, "invalid JSON body"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var req *http.Request
			if tc.body == "" {
				req = httptest.NewRequest(http.MethodPost, "/api/certificate/issue", nil)
			} else {
				req = httptest.NewRequest(http.MethodPost, "/api/certificate/issue", strings.NewReader(tc.body))
			}
			w := httptest.NewRecorder()
			(&Server{}).handleCertificateIssue(w, req)
			if w.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d: %s", w.Code, tc.wantStatus, w.Body.String())
			}
			body := w.Body.String()
			if !strings.Contains(body, tc.wantText) {
				t.Errorf("generic message %q missing: %s", tc.wantText, body)
			}
			for _, marker := range []string{"/Users/", "SIFT_HOME", "certificates.jsonl"} {
				if strings.Contains(body, marker) {
					t.Errorf("response leaked internal detail %q: %s", marker, body)
				}
			}
		})
	}
}

// TestCertificateTransparencyLifecycle proves the dashboard loop: a certificate
// issued with transparency on is anchored, and verifying it checks the
// inclusion proof. A second, unanchored certificate fails the required policy.
func TestCertificateTransparencyLifecycle(t *testing.T) {
	home := resetCertStoreForTest(t)
	s := NewServer()
	s.SetTranslogDir(filepath.Join(home, "translog"))
	s.SetWitnessDir(filepath.Join(home, "witness"))

	t.Setenv("SIFT_TRANSPARENCY", "true")
	t.Setenv("SIFT_TRANSPARENCY_WITNESS", "true")

	body, err := json.Marshal(map[string]any{"report": pentestReportJSON(), "issuer": "test-issuer"})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/certificate/issue", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.handleCertificateIssue(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("issue = %d: %s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("X-Certificate-Anchored"); got != "0" {
		t.Fatalf("X-Certificate-Anchored = %q, want 0", got)
	}
	certJSON := w.Body.Bytes()

	verify := func(payload []byte, require bool) map[string]any {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/certificate/verify", bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.handleCertificateVerify(w, req)
		var resp map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode verify response: %v (%s)", err, w.Body.String())
		}
		return resp
	}

	t.Setenv("SIFT_TRANSPARENCY_REQUIRE", "false")
	resp := verify(certJSON, false)
	if resp["valid"] != true {
		t.Fatalf("verify valid = %v: %v", resp["valid"], resp)
	}
	tr, _ := resp["transparency"].(map[string]any)
	if tr == nil || tr["verified"] != true || tr["anchored"] != true {
		t.Fatalf("transparency = %v", tr)
	}

	// Issued while transparency was off: unanchored.
	t.Setenv("SIFT_TRANSPARENCY", "false")
	t.Setenv("SIFT_TRANSPARENCY_WITNESS", "false")
	w = httptest.NewRecorder()
	s.handleCertificateIssue(w, httptest.NewRequest(http.MethodPost, "/api/certificate/issue", bytes.NewReader(body)))
	if w.Code != http.StatusOK || w.Header().Get("X-Certificate-Anchored") != "" {
		t.Fatalf("unanchored issue = %d anchor=%q", w.Code, w.Header().Get("X-Certificate-Anchored"))
	}
	plainJSON := w.Body.Bytes()

	// The required policy now rejects the unanchored certificate...
	t.Setenv("SIFT_TRANSPARENCY_REQUIRE", "true")
	resp = verify(plainJSON, true)
	if resp["valid"] != false {
		t.Fatalf("required policy accepted an unanchored certificate: %v", resp)
	}
	if reason, _ := resp["reason"].(string); !strings.Contains(reason, "not anchored") {
		t.Errorf("reason = %q", reason)
	}

	// ...but still accepts the anchored one, proving the policy is about the
	// anchor, not about the certificate's signature.
	resp = verify(certJSON, true)
	if resp["valid"] != true {
		t.Fatalf("required policy rejected an anchored certificate: %v", resp)
	}
}

// TestCertificateEmbeddedProofVerifiesWithoutLog proves a downloaded
// certificate is self-verifying: the proof travels inside it, so a dashboard
// with an empty log still reports it as logged and verified.
func TestCertificateEmbeddedProofVerifiesWithoutLog(t *testing.T) {
	home := resetCertStoreForTest(t)
	s := NewServer()
	s.SetTranslogDir(filepath.Join(home, "translog"))
	s.SetWitnessDir(filepath.Join(home, "witness"))
	t.Setenv("SIFT_TRANSPARENCY", "true")
	t.Setenv("SIFT_TRANSPARENCY_WITNESS", "true")

	body, err := json.Marshal(map[string]any{"report": pentestReportJSON(), "issuer": "test-issuer"})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	w := httptest.NewRecorder()
	s.handleCertificateIssue(w, httptest.NewRequest(http.MethodPost, "/api/certificate/issue", bytes.NewReader(body)))
	if w.Code != http.StatusOK {
		t.Fatalf("issue = %d: %s", w.Code, w.Body.String())
	}
	var issued certificate.Certificate
	if err := json.Unmarshal(w.Body.Bytes(), &issued); err != nil {
		t.Fatalf("decode cert: %v", err)
	}
	if issued.Transparency == nil || !issued.Transparency.Witnessed() {
		t.Fatalf("issue response has no witnessed bundle: %+v", issued.Transparency)
	}

	// The stored certificate is unchanged: the bundle is an export, not state.
	if stored, ok := certStoreGet(issued.CertificateID); !ok || stored.Transparency != nil {
		t.Errorf("store was mutated with the bundle (ok=%v)", ok)
	}

	// Download enriches the artifact with the proof.
	dw := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/certificate/download/"+issued.CertificateID+"?format=json", nil)
	s.handleCertificateDownload(dw, req)
	if dw.Code != http.StatusOK {
		t.Fatalf("download = %d: %s", dw.Code, dw.Body.String())
	}
	var downloaded certificate.Certificate
	if err := json.Unmarshal(dw.Body.Bytes(), &downloaded); err != nil {
		t.Fatalf("decode download: %v", err)
	}
	if downloaded.Transparency == nil {
		t.Fatal("downloaded certificate has no embedded proof")
	}

	// A server with an EMPTY log still verifies the embedded proof.
	offline := NewServer()
	offline.SetTranslogDir(t.TempDir())
	t.Setenv("SIFT_TRANSPARENCY_REQUIRE", "true")
	vw := httptest.NewRecorder()
	offline.handleCertificateVerify(vw, httptest.NewRequest(http.MethodPost, "/api/certificate/verify", bytes.NewReader(dw.Body.Bytes())))
	var resp map[string]any
	if err := json.Unmarshal(vw.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode verify: %v", err)
	}
	if resp["valid"] != true {
		t.Fatalf("embedded proof rejected without a log: %v", resp)
	}
	tr, _ := resp["transparency"].(map[string]any)
	if tr == nil || tr["verified"] != true {
		t.Fatalf("transparency = %v", tr)
	}

	// Tampering with the embedded proof is caught.
	bad := downloaded
	badBundle := *downloaded.Transparency
	badBundle.AuditPath = append([]string(nil), badBundle.AuditPath...)
	if len(badBundle.AuditPath) == 0 {
		badBundle.TreeHead.RootHash = strings.Repeat("0", 64)
	} else {
		badBundle.AuditPath[0] = strings.Repeat("0", 64)
	}
	bad.Transparency = &badBundle
	badJSON, err := json.Marshal(bad)
	if err != nil {
		t.Fatal(err)
	}
	vw = httptest.NewRecorder()
	offline.handleCertificateVerify(vw, httptest.NewRequest(http.MethodPost, "/api/certificate/verify", bytes.NewReader(badJSON)))
	if err := json.Unmarshal(vw.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode tampered verify: %v", err)
	}
	if resp["valid"] != false {
		t.Fatalf("tampered embedded proof accepted: %v", resp)
	}
}

// TestCertificateRevokeEmbedsProof proves the dashboard revocation loop: the
// issuer signs a statement, anchors it, stores it, downloads embed it, and
// verification reports REVOKED even on a server with no log.
func TestCertificateRevokeEmbedsProof(t *testing.T) {
	home := resetCertStoreForTest(t)
	revokedStoreMu.Lock()
	revokedStoreInit = sync.Once{}
	revokedStore = nil
	revocationProofs = nil
	revokedStorePath = ""
	revokedStoreErr = nil
	revokedStoreMu.Unlock()

	s := NewServer()
	s.SetTranslogDir(filepath.Join(home, "translog"))
	s.SetWitnessDir(filepath.Join(home, "witness"))
	t.Setenv("SIFT_TRANSPARENCY", "true")

	body, err := json.Marshal(map[string]any{"report": pentestReportJSON(), "issuer": "test-issuer"})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.handleCertificateIssue(w, httptest.NewRequest(http.MethodPost, "/api/certificate/issue", bytes.NewReader(body)))
	if w.Code != http.StatusOK {
		t.Fatalf("issue = %d: %s", w.Code, w.Body.String())
	}
	var issued certificate.Certificate
	if err := json.Unmarshal(w.Body.Bytes(), &issued); err != nil {
		t.Fatal(err)
	}

	revokeBody, _ := json.Marshal(map[string]any{"certificate_id": issued.CertificateID, "reason": "key compromise"})
	rw := httptest.NewRecorder()
	s.handleCertificateRevoke(rw, httptest.NewRequest(http.MethodPost, "/api/certificate/revoke", bytes.NewReader(revokeBody)))
	if rw.Code != http.StatusOK {
		t.Fatalf("revoke = %d: %s", rw.Code, rw.Body.String())
	}
	var revokedResp map[string]any
	if err := json.Unmarshal(rw.Body.Bytes(), &revokedResp); err != nil {
		t.Fatal(err)
	}
	if revokedResp["revocation_logged"] != true {
		t.Fatalf("revocation was not anchored: %v", revokedResp)
	}

	// Downloads carry the proof.
	dw := httptest.NewRecorder()
	s.handleCertificateDownload(dw, httptest.NewRequest(http.MethodGet, "/api/certificate/download/"+issued.CertificateID+"?format=json", nil))
	if dw.Code != http.StatusOK {
		t.Fatalf("download = %d: %s", dw.Code, dw.Body.String())
	}
	var downloaded certificate.Certificate
	if err := json.Unmarshal(dw.Body.Bytes(), &downloaded); err != nil {
		t.Fatal(err)
	}
	if downloaded.Revocation == nil {
		t.Fatal("downloaded certificate has no revocation proof")
	}
	payload, err := certificate.SignedPayload(&downloaded)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := hex.DecodeString(downloaded.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := downloaded.Revocation.Verify("certificate", downloaded.CertificateID, payload, pub, nil, nil); err != nil {
		t.Fatalf("embedded revocation does not verify: %v", err)
	}

	// A server with an empty log still reports REVOKED from the embedded proof.
	offline := NewServer()
	offline.SetTranslogDir(t.TempDir())
	vw := httptest.NewRecorder()
	offline.handleCertificateVerify(vw, httptest.NewRequest(http.MethodPost, "/api/certificate/verify", bytes.NewReader(dw.Body.Bytes())))
	var resp map[string]any
	if err := json.Unmarshal(vw.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["valid"] != false || resp["revoked"] != true {
		t.Fatalf("verify response = %v", resp)
	}
	if reason, _ := resp["reason"].(string); !strings.Contains(reason, "key compromise") {
		t.Errorf("reason = %q", reason)
	}
}
