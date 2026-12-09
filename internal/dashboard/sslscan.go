package dashboard

import (
	"context"
	"encoding/json"
	"net"
	"net/http"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner"
)

// --- SSL scan dashboard ------------------------------------------------------
const (
	sslscanMaxRequestBody = 32 << 10
)

// SSLScanRequest is the POST body for /api/sslscan.
type SSLScanRequest struct {
	Target     string `json:"target"`
	Authorized string `json:"authorized,omitempty"`
	// Deep additionally probes which TLS versions the target accepts
	// (one extra connection per version, all through the same gate).
	Deep bool `json:"deep,omitempty"`
}

// SSLScanResult is the /api/sslscan response.
type SSLScanResult struct {
	OK        bool     `json:"ok"`
	Target    string   `json:"target"`
	Valid     bool     `json:"valid"`
	Issuer    string   `json:"issuer,omitempty"`
	Subject   string   `json:"subject,omitempty"`
	NotBefore string   `json:"not_before,omitempty"`
	NotAfter  string   `json:"not_after,omitempty"`
	Expired   bool     `json:"expired"`
	SANs      []string `json:"sans,omitempty"`
	Cipher    string   `json:"cipher,omitempty"`
	Version   string   `json:"version,omitempty"`
	Issues    []string `json:"issues,omitempty"`
	Duration  float64  `json:"duration_seconds"`

	ChainLength int `json:"chain_length,omitempty"`
	DaysLeft    int `json:"days_left,omitempty"`

	// Protocols is present when the request asked for a deep scan: TLS
	// version name -> accepted.
	Protocols map[string]bool `json:"protocols,omitempty"`
	Notes     []string        `json:"notes,omitempty"`
}

func sslscanGate(target, ticket string) (owaspGateOutcome, error) {
	return owaspGate(authz.OpScan, target, ticket)
}

func sslscanAudit(e authz.Entry) error { return owaspAudit(e) }

func (s *Server) handleSSLScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		owaspWriteError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	if !sameOrigin(r) {
		owaspWriteError(w, http.StatusForbidden, "cross-origin requests are not allowed")
		return
	}
	select {
	case s.owaspSem <- struct{}{}:
	default:
		owaspWriteError(w, http.StatusConflict, "a scan is already running — wait for it to finish")
		return
	}
	defer func() { <-s.owaspSem }()

	r.Body = http.MaxBytesReader(w, r.Body, sslscanMaxRequestBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var req SSLScanRequest
	if err := dec.Decode(&req); err != nil {
		owaspWriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	parsed, err := owaspValidateTarget(req.Target)
	if err != nil {
		owaspWriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	target := parsed.String()

	decision, err := sslscanGate(target, req.Authorized)
	if err != nil {
		code, msg := gateHTTPError(err)
		owaspWriteError(w, code, msg)
		return
	}
	auditErr := sslscanAudit(authz.Entry{Action: authz.OpScan.String(), Targets: []string{target}, Actor: auditActor(r.Context()), IPs: decision.IPs, Class: decision.Class, Allowed: decision.Allowed, Rule: decision.Rule, Reason: decision.Reason, Argv: []string{"Sift dashboard", "POST /api/sslscan"}})
	if !decision.Allowed {
		reason := decision.Reason
		if auditErr != nil {
			reason += " (audit log unavailable: " + auditErr.Error() + ")"
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "denied": true, "reason": reason})
		return
	}
	if auditErr != nil {
		owaspWriteError(w, http.StatusInternalServerError, "cannot record the authorization decision: "+auditErr.Error())
		return
	}

	// ScanSSL needs host:port; parsed.String() includes the scheme which breaks dialing.
	var scanTarget string
	if p := parsed.Port(); p != "" {
		scanTarget = net.JoinHostPort(parsed.Hostname(), p)
	} else if parsed.Scheme == "https" {
		scanTarget = net.JoinHostPort(parsed.Hostname(), "443")
	} else {
		scanTarget = net.JoinHostPort(parsed.Hostname(), "80")
	}

	control := authz.DialControl(decision.ClassValue)
	result := scanner.ScanSSLWithControl(context.Background(), scanTarget, control)
	out := SSLScanResult{OK: true, Target: target, Valid: result.Valid, Issuer: result.Issuer, Subject: result.Subject, NotBefore: result.NotBefore, NotAfter: result.NotAfter, Expired: result.Expired, SANs: result.SANs, Cipher: result.Cipher, Version: result.Version, Issues: result.Issues, Duration: result.Duration.Seconds(), ChainLength: result.ChainLength, DaysLeft: result.DaysLeft}
	if req.Deep {
		out.Protocols = scanner.TLSVersionSupport(context.Background(), scanTarget, control)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}
