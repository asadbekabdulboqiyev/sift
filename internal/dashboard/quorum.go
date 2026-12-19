package dashboard

// quorum.go exposes the M-of-N approval state machine over /api/quorum/*.
//
// Officer identities live in the officer registry on disk, never in the
// request: an approval is an Ed25519 signature over the request digest,
// verified against the registered key. The dashboard cannot sign on an
// officer's behalf, so approvals arrive as pre-made signatures (the officer
// signs the digest with their key, possibly in an HSM).

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/alertwire"
	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/quorum"
	"github.com/asadbekabdulboqiyev/sift/internal/tenant"
)

var errQuorumNotConfigured = errors.New("quorum: no officer registry is configured on this server")

// quorumService opens the configured service and resolves the workspace from
// the verified session (never from a request header).
func (s *Server) quorumService(r *http.Request) (*quorum.Service, string, error) {
	storeDir, officersFile := quorum.Paths(authz.ConfigHome())
	svc, configured, err := quorum.Open(storeDir, officersFile)
	if err != nil {
		return nil, "", err
	}
	if !configured {
		return nil, "", errQuorumNotConfigured
	}
	// SOC alerting: requests and approvals flow to the configured transports
	// (the hook is non-blocking and a no-op when alerting is not configured).
	alertwire.InstallQuorumHooks(svc)
	tenantID := tenant.FromContext(r.Context())
	if tenantID == "" {
		tenantID = "default"
	}
	return svc, tenantID, nil
}

// requireQuorum refuses when quorum is configured and no approved request
// covers (action, resource). An unconfigured deployment keeps the historical
// behaviour: quorum is simply not in force.
func (s *Server) requireQuorum(r *http.Request, action, resource string) error {
	svc, tenantID, err := s.quorumService(r)
	if errors.Is(err, errQuorumNotConfigured) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = svc.Require(r.Context(), tenantID, action, resource)
	return err
}

// writeQuorumError maps the package's sentinel errors onto HTTP statuses.
func writeQuorumError(w http.ResponseWriter, err error) {
	status := http.StatusBadRequest
	switch {
	case errors.Is(err, quorum.ErrNotFound):
		status = http.StatusNotFound
	case errors.Is(err, errQuorumNotConfigured):
		status = http.StatusServiceUnavailable
	case errors.Is(err, quorum.ErrExpired), errors.Is(err, quorum.ErrDuplicate),
		errors.Is(err, quorum.ErrUnknownOfficer), errors.Is(err, quorum.ErrBadSignature),
		errors.Is(err, quorum.ErrInvalid):
		status = http.StatusBadRequest
	}
	http.Error(w, err.Error(), status)
}

func decodeQuorumBody(w http.ResponseWriter, r *http.Request, into any) bool {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return false
	}
	if !sameOrigin(r) {
		http.Error(w, "cross-origin requests are not allowed", http.StatusForbidden)
		return false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAPIRequestBody))
	if err != nil {
		http.Error(w, "request body too large or unreadable", http.StatusRequestEntityTooLarge)
		return false
	}
	if err := json.Unmarshal(body, into); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return false
	}
	return true
}

// handleQuorumList returns the workspace's requests (GET).
func (s *Server) handleQuorumList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "GET required", http.StatusMethodNotAllowed)
		return
	}
	svc, tenantID, err := s.quorumService(r)
	if err != nil {
		writeQuorumError(w, err)
		return
	}
	list, err := svc.List(r.Context(), tenantID, 200)
	if err != nil {
		writeQuorumError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, map[string]any{"tenant": tenantID, "requests": list})
}

// handleQuorumStatus returns one request including its digest (GET ?id=).
func (s *Server) handleQuorumStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "GET required", http.StatusMethodNotAllowed)
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		http.Error(w, "id is required", http.StatusBadRequest)
		return
	}
	svc, tenantID, err := s.quorumService(r)
	if err != nil {
		writeQuorumError(w, err)
		return
	}
	req, err := svc.Status(r.Context(), tenantID, id)
	if err != nil {
		writeQuorumError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, map[string]any{"request": req, "digest": hex.EncodeToString(req.Digest())})
}

// quorumRequestAPI is the POST /api/quorum/request body.
type quorumRequestAPI struct {
	Action      string   `json:"action"`
	Resource    string   `json:"resource"`
	Threshold   int      `json:"threshold"`
	Officers    []string `json:"officers"`
	RequestedBy string   `json:"requested_by"`
	ExpiresSecs int      `json:"expires_seconds"`
}

// handleQuorumRequest opens a new approval request.
func (s *Server) handleQuorumRequest(w http.ResponseWriter, r *http.Request) {
	var body quorumRequestAPI
	if !decodeQuorumBody(w, r, &body) {
		return
	}
	svc, tenantID, err := s.quorumService(r)
	if err != nil {
		writeQuorumError(w, err)
		return
	}
	req, err := svc.Request(r.Context(), tenantID, body.Action, body.Resource, body.RequestedBy, body.Threshold, body.Officers)
	if err != nil {
		writeQuorumError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusCreated)
	writeJSON(w, map[string]any{"request": req, "digest": hex.EncodeToString(req.Digest())})
}

// quorumApproveAPI is the POST /api/quorum/approve body.
type quorumApproveAPI struct {
	ID        string `json:"id"`
	Officer   string `json:"officer"`
	Signature string `json:"signature"` // hex Ed25519 over the request digest
}

// handleQuorumApprove records an officer's pre-made approval signature.
func (s *Server) handleQuorumApprove(w http.ResponseWriter, r *http.Request) {
	var body quorumApproveAPI
	if !decodeQuorumBody(w, r, &body) {
		return
	}
	sig, err := hex.DecodeString(strings.TrimSpace(body.Signature))
	if err != nil {
		http.Error(w, "signature is not hex", http.StatusBadRequest)
		return
	}
	svc, tenantID, err := s.quorumService(r)
	if err != nil {
		writeQuorumError(w, err)
		return
	}
	req, err := svc.ApproveSignature(r.Context(), tenantID, body.ID, body.Officer, sig)
	if err != nil {
		writeQuorumError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, req)
}
