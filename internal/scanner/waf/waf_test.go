package waf

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"
)

func TestScanWAF(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "cloudflare")
		w.Write([]byte("ok"))
	}))
	defer srv.Close()

	waf, err := ScanWAF(srv.URL)
	if err != nil {
		t.Fatalf("ScanWAF: %v", err)
	}
	if waf == nil {
		t.Fatal("ScanWAF returned nil")
	}
	if waf.Headers == nil {
		t.Error("Headers = nil, want non-nil")
	}
}

func TestScanWAFDeadPort(t *testing.T) {
	_, err := ScanWAF("http://127.0.0.1:1/")
	if err == nil {
		t.Error("ScanWAF(dead port) = nil error, want error")
	}
}

// TestScanWAFDetectsSignature exercises the signature-scoring branches: a
// blocking status with a matching body and a known cookie must name a WAF and
// keep its indicators.
func TestScanWAFDetectsSignature(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "barra_counter_session", Value: "x"})
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("Access Denied by the firewall"))
	}))
	defer srv.Close()

	waf, err := ScanWAFWithControl(srv.URL, nil)
	if err != nil {
		t.Fatalf("ScanWAFWithControl: %v", err)
	}
	if !waf.Detected {
		t.Fatal("Detected = false, want a signature match")
	}
	if waf.Name != "Generic WAF" {
		t.Errorf("Name = %q, want the best-scoring signature (Generic WAF)", waf.Name)
	}
	if waf.Confidence < 40 {
		t.Errorf("Confidence = %v, want at least body+status points", waf.Confidence)
	}
	if len(waf.Indicators) == 0 {
		t.Error("Indicators empty on a detected WAF")
	}
}

// TestScanWAFControlSeesTheDial proves the dial-time control is actually
// consulted with the resolved address, and that its refusal fails the probe.
func TestScanWAFControlSeesTheDial(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	wantAddr := strings.TrimPrefix(srv.URL, "http://")

	var dialed []string
	control := func(network, address string, _ syscall.RawConn) error {
		dialed = append(dialed, network+" "+address)
		return nil
	}
	if _, err := ScanWAFWithControl(srv.URL, control); err != nil {
		t.Fatalf("ScanWAFWithControl: %v", err)
	}
	if len(dialed) == 0 {
		t.Fatal("control was never called")
	}
	if !strings.HasSuffix(dialed[0], " "+wantAddr) || !strings.HasPrefix(dialed[0], "tcp") {
		t.Errorf("control dialed %q, want a tcp dial of %q", dialed[0], wantAddr)
	}

	refuse := func(network, address string, _ syscall.RawConn) error {
		return errors.New("out of scope")
	}
	if _, err := ScanWAFWithControl(srv.URL, refuse); err == nil {
		t.Fatal("a refused dial must fail the probe")
	}
}
