package dashboard

// posture.go exposes the deployment's security posture as one JSON document
// for the executive status strip. Every field is derived from configuration
// actually present in this process, never hardcoded:
//
//	posture    ENTERPRISE when any enterprise component is configured,
//	           AIR-GAPPED when the dial guard is on, STANDALONE otherwise
//	crypto     the signature suite the protocol uses (Ed25519; hybrid PQ is
//	           not implemented, so it is never claimed)
//	signer     scheme of SIFT_SIGNER (LOCAL when unset)
//	quorum     the officer registry: threshold, officer count, pending requests
//	workspace  the verified session tenant (default when unscoped)
//	siem       whether this process has a SIEM dispatcher wired

import (
	"context"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/guard"
	"github.com/asadbekabdulboqiyev/sift/internal/quorum"
	"github.com/asadbekabdulboqiyev/sift/internal/tenant"
)

// QuorumPosture describes the officer registry, if one is configured.
type QuorumPosture struct {
	Configured bool `json:"configured"`
	Threshold  int  `json:"threshold,omitempty"`
	Officers   int  `json:"officers,omitempty"`
	Pending    int  `json:"pending,omitempty"`
}

// Posture is the executive status document served at /api/posture.
type Posture struct {
	Posture   string        `json:"posture"`
	AirGapped bool          `json:"air_gapped"`
	Crypto    string        `json:"crypto"`
	Signer    string        `json:"signer"`
	Quorum    QuorumPosture `json:"quorum"`
	Workspace string        `json:"workspace"`
	SIEM      bool          `json:"siem"`
}

// signerLabel names the configured signing backend without revealing its ref
// (which can contain a path or an endpoint).
func signerLabel() string {
	scheme, _ := attest.SplitSignerRef(strings.TrimSpace(os.Getenv("SIFT_SIGNER")))
	switch scheme {
	case attest.SchemeVault:
		return "VAULT"
	case attest.SchemeAWSKMS:
		return "AWS KMS"
	case attest.SchemePKCS11:
		return "PKCS#11 HSM"
	default:
		return "LOCAL"
	}
}

// quorumPosture reads the officer registry and counts pending requests. An
// unreadable registry is reported as not configured rather than failing the
// whole posture document: the strip is informational, the enforcement points
// have their own fail-closed handling.
func quorumPosture(tenantID string) QuorumPosture {
	storeDir, officersFile := quorum.Paths(authz.ConfigHome())
	svc, configured, err := quorum.Open(storeDir, officersFile)
	if err != nil || !configured {
		return QuorumPosture{}
	}
	out := QuorumPosture{Configured: true}
	if list, err := svc.List(context.Background(), tenantID, 0); err == nil {
		now := time.Now().UTC()
		for _, req := range list {
			if req.State == quorum.StatePending && req.ExpiresAt.After(now) {
				out.Pending++
			}
		}
	}
	out.Threshold, out.Officers = svc.Registry()
	return out
}

// handlePosture serves GET /api/posture.
func (s *Server) handlePosture(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "GET required", http.StatusMethodNotAllowed)
		return
	}
	tenantID := tenant.FromContext(r.Context())
	if tenantID == "" {
		tenantID = "default"
	}
	p := Posture{
		AirGapped: guard.Enabled() || guard.FromEnv(),
		Crypto:    "Ed25519",
		Signer:    signerLabel(),
		Quorum:    quorumPosture(tenantID),
		Workspace: tenantID,
		// No SIEM dispatcher is wired into the dashboard binary; when one is,
		// this must come from it instead of being assumed.
		SIEM: false,
	}
	enterprise := p.Signer != "LOCAL" || p.Quorum.Configured ||
		strings.TrimSpace(os.Getenv("SIFT_LDAP_URL")) != "" ||
		strings.TrimSpace(os.Getenv("SIFT_SAML_IDP_CERT")) != ""
	switch {
	case p.AirGapped:
		p.Posture = "AIR-GAPPED"
	case enterprise:
		p.Posture = "ENTERPRISE"
	default:
		p.Posture = "STANDALONE"
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, p)
}
