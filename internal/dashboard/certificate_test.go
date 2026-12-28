package dashboard

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
	"github.com/asadbekabdulboqiyev/sift/internal/revocation"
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

// resetRevokedStoreForTest gives the test its own home and an empty
// revocation store (the sync.Once would otherwise pin the first test's
// home for the whole package run).
func resetRevokedStoreForTest(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("SIFT_HOME", home)
	revokedStoreMu.Lock()
	defer revokedStoreMu.Unlock()
	revokedStoreInit = sync.Once{}
	revokedStore = nil
	revocationProofs = nil
	revocationMeta = nil
	revokedStorePath = ""
	revokedStoreErr = nil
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
	if cert.Version != certificate.VersionV6 {
		t.Errorf("version = %q, want %q", cert.Version, certificate.VersionV6)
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

// TestCertificateDownloadEvidenceBundle proves the one-click bundle carries
// all four artifacts and that each one still verifies on its own.
func TestCertificateDownloadEvidenceBundle(t *testing.T) {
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
	req := httptest.NewRequest(http.MethodGet, "/api/certificate/download/"+cert.CertificateID+"?format=bundle", nil)
	w = httptest.NewRecorder()
	(&Server{}).handleCertificateDownload(w, req)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/zip" {
		t.Fatalf("bundle = %d %s: %s", w.Code, w.Header().Get("Content-Type"), w.Body.String())
	}
	raw := w.Body.Bytes()
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatalf("zip: %v", err)
	}
	files := map[string][]byte{}
	modes := map[string]os.FileMode{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		files[f.Name] = b
		modes[f.Name] = f.Mode()
	}
	// The self-verifying contract: exactly these eight members, fixed names.
	want := certificate.EvidenceMemberNames()
	if len(files) != len(want) {
		t.Fatalf("bundle has %d members (%v), want %d", len(files), files, len(want))
	}
	for _, name := range want {
		if len(files[name]) == 0 {
			t.Fatalf("bundle is missing %s (has %v)", name, len(files))
		}
	}
	if modes["verify.sh"]&0o111 == 0 {
		t.Fatalf("verify.sh is not executable: %v", modes["verify.sh"])
	}
	if _, err := certificate.VerifyPDF(files["cert.pdf"], nil, false); err != nil {
		t.Fatalf("bundled PDF does not verify: %v", err)
	}
	if _, err := certificate.VerifyBytes(files["cert.json"]); err != nil {
		t.Fatalf("bundled JSON does not verify: %v", err)
	}
	var vc certificate.W3CVC
	if err := json.Unmarshal(files["cert-vc.json"], &vc); err != nil {
		t.Fatalf("bundled VC: %v", err)
	}
	pub, err := hex.DecodeString(cert.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := certificate.VerifyW3CVC(vc, pub); err != nil {
		t.Fatalf("bundled VC does not verify: %v", err)
	}
	block, _ := pem.Decode(files["cert-x509.pem"])
	if block == nil {
		t.Fatal("bundled PEM is not PEM")
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		t.Fatalf("bundled X.509 does not parse: %v", err)
	}
	// The trust anchor must be the issuer key itself, not a lookalike.
	anchor, _ := pem.Decode(files["trust-anchor.pub"])
	if anchor == nil {
		t.Fatal("trust-anchor.pub is not PEM")
	}
	apk, err := x509.ParsePKIXPublicKey(anchor.Bytes)
	if err != nil {
		t.Fatalf("trust anchor does not parse: %v", err)
	}
	if hex.EncodeToString(apk.(ed25519.PublicKey)) != strings.ToLower(cert.PublicKey) {
		t.Fatal("trust-anchor.pub is not the certificate's issuer key")
	}
	var snap certificate.CRLSnapshot
	if err := json.Unmarshal(files["crl-snapshot.json"], &snap); err != nil {
		t.Fatalf("crl snapshot: %v", err)
	}
	if snap.CertificateID != cert.CertificateID || snap.Status == "" || len(snap.Entries) != 1 {
		t.Fatalf("crl snapshot = %+v", snap)
	}
	if !strings.Contains(string(files["VERIFY_INSTRUCTIONS.txt"]), "verify.sh") {
		t.Fatal("instructions do not mention the one-command verifier")
	}
	if !strings.Contains(string(files["verify.sh"]), "sift verify cert.json") {
		t.Fatal("verify.sh does not verify the certificate")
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

// TestCertificateRevokeStatusSurfaces proves the reported bug is fixed:
// after revocation, history, pentest-latest, certificate get, HTML
// download and timeline all report REVOKED (previously every one of them
// presented the certificate as active — only /api/timeline and the verify
// endpoint knew).
func TestCertificateRevokeStatusSurfaces(t *testing.T) {
	_ = resetCertStoreForTest(t)
	_ = resetRevokedStoreForTest(t)
	s := NewServer()

	if w := issueCertificateRequest(t, pentestReportJSON()); w.Code != http.StatusOK {
		t.Fatalf("issue = %d: %s", w.Code, w.Body.String())
	}
	certs := certStoreList()
	if len(certs) != 1 {
		t.Fatalf("store has %d certs, want 1", len(certs))
	}
	issued := certs[0]

	// Remember this scan as the latest pentest, as rememberPentest would.
	if err := saveLastPentest(lastPentestRecord{CertificateID: issued.CertificateID}); err != nil {
		t.Fatalf("saveLastPentest: %v", err)
	}

	revokeBody, _ := json.Marshal(map[string]any{"certificate_id": issued.CertificateID, "reason": "key compromise"})
	rw := httptest.NewRecorder()
	s.handleCertificateRevoke(rw, httptest.NewRequest(http.MethodPost, "/api/certificate/revoke", bytes.NewReader(revokeBody)))
	if rw.Code != http.StatusOK {
		t.Fatalf("revoke = %d: %s", rw.Code, rw.Body.String())
	}
	var revokeResp map[string]any
	if err := json.Unmarshal(rw.Body.Bytes(), &revokeResp); err != nil {
		t.Fatal(err)
	}
	if revokeResp["revoked"] != true || revokeResp["revocation_signed"] != true || revokeResp["status"] != "revoked" {
		t.Fatalf("revoke response = %v", revokeResp)
	}

	// History summary carries the live status.
	hw := httptest.NewRecorder()
	s.handleCertificateHistory(hw, httptest.NewRequest(http.MethodGet, "/api/certificate/history", nil))
	if hw.Code != http.StatusOK {
		t.Fatalf("history = %d: %s", hw.Code, hw.Body.String())
	}
	if hw.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("history Cache-Control = %q, want no-store", hw.Header().Get("Cache-Control"))
	}
	var hist struct {
		Certificates []CertificateSummary `json:"certificates"`
	}
	if err := json.Unmarshal(hw.Body.Bytes(), &hist); err != nil {
		t.Fatal(err)
	}
	if len(hist.Certificates) != 1 {
		t.Fatalf("history has %d certs, want 1", len(hist.Certificates))
	}
	sum := hist.Certificates[0]
	if !sum.Revoked || sum.Status != "revoked" || sum.RevocationReason != "key compromise" || sum.RevokedAt == "" || !sum.RevocationProofVerified {
		t.Errorf("history summary = %+v, want revoked with reason/time/verified proof", sum)
	}

	// Pentest-latest response carries it too, with no-store.
	lw := httptest.NewRecorder()
	s.handlePentestLatest(lw, httptest.NewRequest(http.MethodGet, "/api/pentest/latest", nil))
	if lw.Code != http.StatusOK {
		t.Fatalf("latest = %d: %s", lw.Code, lw.Body.String())
	}
	if lw.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("latest Cache-Control = %q, want no-store", lw.Header().Get("Cache-Control"))
	}
	var latest lastPentestResponse
	if err := json.Unmarshal(lw.Body.Bytes(), &latest); err != nil {
		t.Fatal(err)
	}
	if !latest.Revoked || latest.Status != "revoked" || latest.RevocationReason != "key compromise" {
		t.Errorf("latest revocation = revoked:%v status:%q reason:%q, want revoked", latest.Revoked, latest.Status, latest.RevocationReason)
	}

	// Certificate get attaches the verified proof even with transparency off.
	gw := httptest.NewRecorder()
	s.handleCertificateGet(gw, httptest.NewRequest(http.MethodGet, "/api/certificate/get?id="+issued.CertificateID, nil))
	if gw.Code != http.StatusOK {
		t.Fatalf("get = %d: %s", gw.Code, gw.Body.String())
	}
	var got certificate.Certificate
	if err := json.Unmarshal(gw.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Revocation == nil {
		t.Fatal("certificate get has no revocation proof (transparency-off path dropped it)")
	}

	// HTML download keeps the signed page: v5 signs the seal template and the
	// revocation provenance is part of the seal, so a proof attached after
	// signing cannot be rendered into the page without invalidating the
	// certificate. The revocation therefore travels in the JSON download (and
	// in the verify verdict), which is asserted here; the signed page must
	// still not claim the certificate is active.
	dw := httptest.NewRecorder()
	s.handleCertificateDownload(dw, httptest.NewRequest(http.MethodGet, "/api/certificate/download/"+issued.CertificateID+"?format=html", nil))
	if dw.Code != http.StatusOK {
		t.Fatalf("html download = %d: %s", dw.Code, dw.Body.String())
	}
	if strings.Contains(dw.Body.String(), ">active<") {
		t.Error("HTML download says active")
	}
	jw := httptest.NewRecorder()
	s.handleCertificateDownload(jw, httptest.NewRequest(http.MethodGet, "/api/certificate/download/"+issued.CertificateID+"?format=json", nil))
	if jw.Code != http.StatusOK {
		t.Fatalf("json download = %d: %s", jw.Code, jw.Body.String())
	}
	var downloaded certificate.Certificate
	if err := json.Unmarshal(jw.Body.Bytes(), &downloaded); err != nil {
		t.Fatal(err)
	}
	if downloaded.Revocation == nil {
		t.Error("JSON download carries no revocation proof")
	}

	// Timeline top-level + stage agree.
	tw := httptest.NewRecorder()
	s.handleTimeline(tw, httptest.NewRequest(http.MethodGet, "/api/timeline?id="+issued.CertificateID, nil))
	if tw.Code != http.StatusOK {
		t.Fatalf("timeline = %d: %s", tw.Code, tw.Body.String())
	}
	var tl struct {
		Status  string `json:"status"`
		Revoked bool   `json:"revoked"`
		Stages  []struct {
			Name  string `json:"name"`
			State string `json:"state"`
		} `json:"stages"`
	}
	if err := json.Unmarshal(tw.Body.Bytes(), &tl); err != nil {
		t.Fatal(err)
	}
	if !tl.Revoked || tl.Status != "revoked" {
		t.Errorf("timeline top-level = revoked:%v status:%q, want revoked", tl.Revoked, tl.Status)
	}
	found := false
	for _, st := range tl.Stages {
		if st.Name == "Active / Revoked" && st.State == "revoked" {
			found = true
		}
	}
	if !found {
		t.Errorf("timeline stages = %+v, want Active/Revoked stage revoked", tl.Stages)
	}
}

// TestCertificateRevokeAfterRotationEmbedsProof proves a certificate
// issued before a key rotation can still be revoked with a signed proof:
// rotation archives the old key for exactly this, but the revoke path
// only loaded the current key, so the proof was silently never created
// and downloads kept verifying as active.
func TestCertificateRevokeAfterRotationEmbedsProof(t *testing.T) {
	_ = resetCertStoreForTest(t)
	_ = resetRevokedStoreForTest(t)
	s := NewServer()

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

	rw := httptest.NewRecorder()
	s.handleIssuerRotate(rw, httptest.NewRequest(http.MethodPost, "/api/issuer/rotate", strings.NewReader(`{"reason":"test"}`)))
	if rw.Code != http.StatusOK {
		t.Fatalf("rotate = %d: %s", rw.Code, rw.Body.String())
	}

	revokeBody, _ := json.Marshal(map[string]any{"certificate_id": issued.CertificateID, "reason": "post-rotation revoke"})
	rv := httptest.NewRecorder()
	s.handleCertificateRevoke(rv, httptest.NewRequest(http.MethodPost, "/api/certificate/revoke", bytes.NewReader(revokeBody)))
	if rv.Code != http.StatusOK {
		t.Fatalf("revoke = %d: %s", rv.Code, rv.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rv.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["revocation_signed"] != true {
		t.Fatalf("revocation_signed = %v, want true (archived key must sign); resp=%v", resp["revocation_signed"], resp)
	}

	dw := httptest.NewRecorder()
	s.handleCertificateDownload(dw, httptest.NewRequest(http.MethodGet, "/api/certificate/download/"+issued.CertificateID+"?format=json", nil))
	var downloaded certificate.Certificate
	if err := json.Unmarshal(dw.Body.Bytes(), &downloaded); err != nil {
		t.Fatal(err)
	}
	if downloaded.Revocation == nil {
		t.Fatal("downloaded certificate has no revocation proof after rotation")
	}
	if downloaded.Revocation.Statement.IssuerKey != issued.PublicKey {
		t.Errorf("revocation issuer = %q, want the pre-rotation key %q", downloaded.Revocation.Statement.IssuerKey, issued.PublicKey)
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
}

// TestCertificateIssueDeniedLeavesNoTrace proves the permission check now
// runs before any side effect: a denied issuance stores nothing.
func TestCertificateIssueDeniedLeavesNoTrace(t *testing.T) {
	_ = resetCertStoreForTest(t)
	_ = resetRevokedStoreForTest(t)
	s := NewServer()
	s.permissions = authz.PermissionSet{
		authz.OpCertIssue: {
			"certificate": {Operation: authz.OpCertIssue, Resource: "certificate", OrgID: "org-a"},
		},
	}
	body, _ := json.Marshal(map[string]any{"report": pentestReportJSON(), "issuer": "test-issuer"})
	w := httptest.NewRecorder()
	s.handleCertificateIssue(w, httptest.NewRequest(http.MethodPost, "/api/certificate/issue", bytes.NewReader(body)))
	if w.Code != http.StatusForbidden {
		t.Fatalf("denied issue = %d: %s", w.Code, w.Body.String())
	}
	if n := len(certStoreList()); n != 0 {
		t.Fatalf("denied issue stored %d certificates, want 0", n)
	}
}

// TestCertificateRevokeDeniedLeavesCertActive proves revocation now
// checks permission before mutating the store.
func TestCertificateRevokeDeniedLeavesCertActive(t *testing.T) {
	_ = resetCertStoreForTest(t)
	_ = resetRevokedStoreForTest(t)
	if w := issueCertificateRequest(t, pentestReportJSON()); w.Code != http.StatusOK {
		t.Fatalf("issue = %d: %s", w.Code, w.Body.String())
	}
	certs := certStoreList()
	if len(certs) != 1 {
		t.Fatalf("store has %d certs, want 1", len(certs))
	}
	restricted := NewServer()
	restricted.permissions = authz.PermissionSet{
		authz.OpCertRevoke: {
			"certificate": {Operation: authz.OpCertRevoke, Resource: "certificate", OrgID: "org-a"},
		},
	}
	revokeBody, _ := json.Marshal(map[string]any{"certificate_id": certs[0].CertificateID, "reason": "nope"})
	rw := httptest.NewRecorder()
	restricted.handleCertificateRevoke(rw, httptest.NewRequest(http.MethodPost, "/api/certificate/revoke", bytes.NewReader(revokeBody)))
	if rw.Code != http.StatusForbidden {
		t.Fatalf("denied revoke = %d: %s", rw.Code, rw.Body.String())
	}
	if st := dashboardCertificateRevocationStatus(certs[0]); st.Revoked {
		t.Fatal("denied revoke still marked the certificate revoked")
	}
}

// TestCertStoreRevokeUnknownIDIs404 proves unknown and already-revoked are
// no longer conflated into one 409.
func TestCertStoreRevokeUnknownIDIs404(t *testing.T) {
	_ = resetCertStoreForTest(t)
	_ = resetRevokedStoreForTest(t)
	s := NewServer()
	body, _ := json.Marshal(map[string]any{"certificate_id": "ss-cert-doesnotexist", "reason": "x"})
	w := httptest.NewRecorder()
	s.handleCertificateRevoke(w, httptest.NewRequest(http.MethodPost, "/api/certificate/revoke", bytes.NewReader(body)))
	if w.Code != http.StatusNotFound {
		t.Fatalf("unknown revoke = %d: %s", w.Code, w.Body.String())
	}
	if certStoreIsRevoked("ss-cert-doesnotexist") {
		t.Fatal("unknown ID was recorded as revoked")
	}
}

// TestCertStoreRevokeWriteFailureDoesNotMarkMemory proves the in-memory
// mark now happens only after a successful persist (previously a failed
// write left the process believing the cert revoked until restart).
func TestCertStoreRevokeWriteFailureDoesNotMarkMemory(t *testing.T) {
	_ = resetRevokedStoreForTest(t)
	if err := revokedStoreEnsure(); err != nil {
		t.Fatal(err)
	}
	revokedStoreMu.Lock()
	revokedStorePath = t.TempDir() // a directory: appends must fail
	revokedStoreMu.Unlock()

	revoked, err := certStoreRevoke("ss-cert-failwrite", "reason")
	if err == nil {
		t.Fatal("certStoreRevoke against a directory path succeeded, want error")
	}
	if revoked {
		t.Fatal("certStoreRevoke reported revoked=true on write failure")
	}
	if certStoreIsRevoked("ss-cert-failwrite") {
		t.Fatal("failed write left in-memory revocation mark")
	}
}

// TestCertStoreStoreRevocationMarksLocalRevoked proves the proof-only
// store path (the 360° revoke endpoint) marks the ID revoked in the
// running process, not only after a restart reloads revoked.jsonl.
func TestCertStoreStoreRevocationMarksLocalRevoked(t *testing.T) {
	_ = resetRevokedStoreForTest(t)
	p := &revocation.Proof{Statement: revocation.Statement{
		Version:      revocation.Version,
		ArtifactKind: "audit360",
		ArtifactID:   "ss-cert-proofonly",
		Reason:       "seal key compromised",
		RevokedAt:    "2026-12-08T00:00:00Z",
	}}
	if err := certStoreStoreRevocation("ss-cert-proofonly", p); err != nil {
		t.Fatal(err)
	}
	if !certStoreIsRevoked("ss-cert-proofonly") {
		t.Fatal("proof-only store did not mark the ID revoked in-process")
	}
	snap := certStoreRevocationSnapshot("ss-cert-proofonly")
	if snap.Reason != "seal key compromised" || snap.RevokedAt == "" {
		t.Errorf("snapshot meta = %+v, want reason/time from the proof", snap)
	}
}

func templatesReportJSON() map[string]any {
	return map[string]any{
		"target":     "http://127.0.0.1:8120",
		"templates":  2,
		"found":      1,
		"started_at": "2026-12-08T17:00:00Z",
		"duration":   1500000000, // 1.5s
		"findings": []map[string]any{{
			"id": "t-high", "severity": "high", "title": "Exposed admin",
			"category": "template", "url": "http://127.0.0.1:8120/admin",
			"cwe": "CWE-200", "confidence": "confirmed", "evidence": "HTTP 200",
			"poc": "curl -s http://127.0.0.1:8120/admin",
		}},
	}
}

// A templates result is certifiable from the dashboard too, with the same
// v5 evidence tuple the CLI records.
func TestCertificateIssueFromTemplatesReport(t *testing.T) {
	resetCertStoreForTest(t)
	t.Setenv("SIFT_HOME", t.TempDir())

	w := issueCertificateRequest(t, templatesReportJSON())
	if w.Code != http.StatusOK {
		t.Fatalf("issue templates report = %d, want 200: %s", w.Code, w.Body.String())
	}
	var cert certificate.Certificate
	if err := json.Unmarshal(w.Body.Bytes(), &cert); err != nil {
		t.Fatalf("decode cert: %v", err)
	}
	if cert.Version != certificate.VersionV6 {
		t.Errorf("version = %q, want %q", cert.Version, certificate.VersionV6)
	}
	if cert.Assessment.Profile != "templates" {
		t.Errorf("profile = %q, want templates", cert.Assessment.Profile)
	}
	if len(cert.Assessment.Findings) != 1 || cert.Assessment.Findings[0].URL == "" {
		t.Errorf("evidence tuple lost: %+v", cert.Assessment.Findings)
	}
}

// TestCertificateExpiryStatus pins that the signed validity period is
// actually applied: an artifact past it is reported as expired (not active),
// a fresh one stays active, and an unparseable period makes no claim.
func TestCertificateExpiryStatus(t *testing.T) {
	resetCertStoreForTest(t)
	t.Setenv("SIFT_HOME", t.TempDir())

	base := certificate.Certificate{
		CertificateID:  "ss-cert-expiry-test",
		SignedAt:       "2026-01-01T00:00:00Z",
		ValidityPeriod: "90 days",
		Assessment:     certificate.Assessment{SignedAt: "2026-01-01T00:00:00Z"},
	}
	st := dashboardCertificateRevocationStatus(base)
	if !st.Expired || st.Status != "expired" {
		t.Fatalf("an old certificate is %q (expired=%v), want expired", st.Status, st.Expired)
	}
	if st.ExpiresAt != "2026-04-01T00:00:00Z" {
		t.Errorf("expires_at = %q, want 2026-04-01T00:00:00Z", st.ExpiresAt)
	}

	fresh := base
	fresh.SignedAt = time.Now().UTC().Add(-24 * time.Hour).Format(time.RFC3339)
	fresh.Assessment.SignedAt = fresh.SignedAt
	if st := dashboardCertificateRevocationStatus(fresh); st.Expired || st.Status != "active" {
		t.Fatalf("a fresh certificate is %q (expired=%v), want active", st.Status, st.Expired)
	}

	odd := base
	odd.ValidityPeriod = "until further notice"
	if st := dashboardCertificateRevocationStatus(odd); st.Expired {
		t.Error("an unparseable validity period must not claim expiry")
	}
}
