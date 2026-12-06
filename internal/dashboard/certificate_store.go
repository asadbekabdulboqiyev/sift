package dashboard

// Certificate storage: issued certificates are persisted as JSON lines in
// $SIFT_HOME/certificates.jsonl so they survive restarts and can be
// downloaded / verified later. Each line is one full Certificate JSON.
//
// Hash chain integrity: every certificate stores the SHA-256 of the previous
// certificate line in its PreviousCertificateHash field. Appending is atomic
// (get last hash + write under one lock) so two concurrent issues cannot
// receive the same predecessor hash.

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
	"github.com/asadbekabdulboqiyev/sift/internal/fsutil"
)

var (
	certStoreMu   sync.Mutex
	certStorePath string
	certStore     []certificate.Certificate // newest first
	certStoreByID map[string]certificate.Certificate
	certStoreHash []string // sha256 of each line, newest first (index 0 = newest)
	certStoreErr  error    // persistent init error, if any
	certStoreInit sync.Once

	// Revocation store: revoked certificate IDs persisted as JSON lines in
	// $SIFT_HOME/revoked.jsonl. A revoked certificate fails verification even
	// if its signature is valid.
	revokedStoreMu   sync.Mutex
	revokedStorePath string
	revokedStore     map[string]struct{} // certificate_id -> {}
	revokedStoreInit sync.Once
	revokedStoreErr  error

	// Org store: organizations persisted as JSON lines in $SIFT_HOME/orgs.jsonl
	orgStoreMu       sync.Mutex
	orgStorePath     string
	orgStore         map[string]string // org_name -> org_id
	orgStoreInit     sync.Once
	orgStoreErr      error
)

func certStoreEnsure() error {
	certStoreInit.Do(func() {
		certStoreErr = certStoreInitOnce()
	})
	return certStoreErr
}

func certStoreInitOnce() error {
	certStoreMu.Lock()
	defer certStoreMu.Unlock()
	home := authz.ConfigHome()
	if err := os.MkdirAll(home, 0o700); err != nil {
		return err
	}
	certStorePath = filepath.Join(home, "certificates.jsonl")
	certStore = nil
	certStoreByID = make(map[string]certificate.Certificate)
	certStoreHash = nil

	f, err := os.Open(filepath.Clean(certStorePath)) // #nosec G304 -- path is the application-managed certificate store in config home
	if err != nil {
		if os.IsNotExist(err) {
			return nil // empty store is valid
		}
		return err
	}
	defer func() { _ = f.Close() }()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 64*1024*1024)
	rawLines := []string{}
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var c certificate.Certificate
		if err := json.Unmarshal([]byte(line), &c); err != nil {
			continue // skip corrupt lines rather than failing the whole store
		}
		h := sha256.Sum256([]byte(line))
		rawLines = append(rawLines, line)
		certStore = append(certStore, c)
		certStoreByID[c.CertificateID] = c
		certStoreHash = append(certStoreHash, hex.EncodeToString(h[:]))
	}
	if sc.Err() != nil {
		return sc.Err()
	}

	// Reverse to newest-first
	for i, j := 0, len(certStore)-1; i < j; i, j = i+1, j-1 {
		certStore[i], certStore[j] = certStore[j], certStore[i]
		certStoreHash[i], certStoreHash[j] = certStoreHash[j], certStoreHash[i]
	}
	_ = rawLines
	return nil
}

// certStoreIssue atomically appends a certificate and returns the stored
// certificate (with PreviousCertificateHash set to the hash of the previous
// newest line) plus the hash of the line that was just written. Two concurrent
// issues cannot receive the same predecessor hash because the lock is held for
// the entire read-modify-write cycle.
func certStoreIssue(c certificate.Certificate) (*certificate.Certificate, string, error) {
	certStoreMu.Lock()
	defer certStoreMu.Unlock()

	prevHash := ""
	if len(certStoreHash) > 0 {
		prevHash = certStoreHash[0] // newest line's hash
	}
	c.PreviousCertificateHash = prevHash
	c.CertificateID = certificate.CertificateID(&c)

	line, err := json.Marshal(c)
	if err != nil {
		return nil, "", err
	}

	f, err := os.OpenFile(filepath.Clean(certStorePath), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600) // #nosec G304 -- path is the application-managed certificate store in config home
	if err != nil {
		return nil, "", err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		_ = f.Close()
		return nil, "", err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return nil, "", err
	}
	if err := f.Close(); err != nil {
		return nil, "", err
	}
	// Best-effort: persist directory entry updates when the store file is newly
	// created or its metadata changes.
	if err := certSyncDir(filepath.Dir(certStorePath)); err != nil {
		return nil, "", err
	}

	h := sha256.Sum256(line)
	hStr := hex.EncodeToString(h[:])

	// Prepend to in-memory store (newest first)
	certStore = append([]certificate.Certificate{c}, certStore...)
	certStoreByID[c.CertificateID] = c
	certStoreHash = append([]string{hStr}, certStoreHash...)

	return &c, hStr, nil
}

func certStoreGet(id string) (certificate.Certificate, bool) {
	certStoreMu.Lock()
	defer certStoreMu.Unlock()
	c, ok := certStoreByID[id]
	return c, ok
}

func certStoreList() []certificate.Certificate {
	certStoreMu.Lock()
	defer certStoreMu.Unlock()
	out := make([]certificate.Certificate, len(certStore))
	copy(out, certStore)
	return out
}

// certStoreVerifyChain walks newest→oldest and checks that each certificate's
// PreviousCertificateHash matches the sha256 of the certificate below it.
// Returns the index of the first break (0 = newest link), or -1 if intact.
func certStoreVerifyChain() int {
	certStoreMu.Lock()
	defer certStoreMu.Unlock()
	for i := 0; i+1 < len(certStore); i++ {
		expected := certStoreHash[i+1]
		if certStore[i].PreviousCertificateHash != expected {
			return i
		}
	}
	return -1
}

// --- Revocation store ---

// revokedStoreEnsure initializes the revocation store from disk.
func revokedStoreEnsure() error {
	revokedStoreInit.Do(func() {
		revokedStoreErr = revokedStoreInitOnce()
	})
	return revokedStoreErr
}

func revokedStoreInitOnce() error {
	revokedStoreMu.Lock()
	defer revokedStoreMu.Unlock()
	home := authz.ConfigHome()
	if err := os.MkdirAll(home, 0o700); err != nil {
		return err
	}
	revokedStorePath = filepath.Join(home, "revoked.jsonl")
	revokedStore = make(map[string]struct{})

	f, err := os.Open(filepath.Clean(revokedStorePath)) // #nosec G304
	if err != nil {
		if os.IsNotExist(err) {
			return nil // empty store is valid
		}
		return err
	}
	defer func() { _ = f.Close() }()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 64*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var entry struct {
			CertificateID string `json:"certificate_id"`
			Reason        string `json:"reason,omitempty"`
			RevokedAt     string `json:"revoked_at,omitempty"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			continue
		}
		if entry.CertificateID != "" {
			revokedStore[entry.CertificateID] = struct{}{}
		}
	}
	return sc.Err()
}

// certStoreIsRevoked returns true if the given certificate ID is revoked.
func certStoreIsRevoked(id string) bool {
	if id == "" {
		return false
	}
	if err := revokedStoreEnsure(); err != nil {
		return false
	}
	revokedStoreMu.Lock()
	defer revokedStoreMu.Unlock()
	_, ok := revokedStore[id]
	return ok
}

// certStoreRevoke marks a certificate as revoked and appends to the revocation
// store. Returns false (no-op) if already revoked.
func certStoreRevoke(id, reason string) (bool, error) {
	if id == "" {
		return false, nil
	}
	if err := revokedStoreEnsure(); err != nil {
		return false, err
	}
	revokedStoreMu.Lock()
	defer revokedStoreMu.Unlock()
	if _, ok := revokedStore[id]; ok {
		return false, nil // already revoked
	}
	revokedStore[id] = struct{}{}

	entry := map[string]any{
		"certificate_id": id,
		"reason":         reason,
		"revoked_at":     certTimestamp(),
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return false, err
	}
	f, err := os.OpenFile(filepath.Clean(revokedStorePath), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600) // #nosec G304
	if err != nil {
		return false, err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		_ = f.Close()
		return false, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return false, err
	}
	if err := f.Close(); err != nil {
		return false, err
	}
	if err := certSyncDir(filepath.Dir(revokedStorePath)); err != nil {
		return false, err
	}
	return true, nil
}

// certStoreRevokedList returns all revoked certificate IDs.
func certStoreRevokedList() []string {
	if err := revokedStoreEnsure(); err != nil {
		return nil
	}
	revokedStoreMu.Lock()
	defer revokedStoreMu.Unlock()
	out := make([]string, 0, len(revokedStore))
	for id := range revokedStore {
		out = append(out, id)
	}
	return out
}

// --- Org store ---

// orgStoreEnsure initializes the org store from disk.
func orgStoreEnsure() error {
	orgStoreInit.Do(func() {
		orgStoreErr = orgStoreInitOnce()
	})
	return orgStoreErr
}

func orgStoreInitOnce() error {
	orgStoreMu.Lock()
	defer orgStoreMu.Unlock()
	home := authz.ConfigHome()
	if err := os.MkdirAll(home, 0o700); err != nil {
		return err
	}
	orgStorePath = filepath.Join(home, "orgs.jsonl")
	orgStore = make(map[string]string)

	f, err := os.Open(filepath.Clean(orgStorePath)) // #nosec G304
	if err != nil {
		if os.IsNotExist(err) {
			return nil // empty store is valid
		}
		return err
	}
	defer func() { _ = f.Close() }()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 64*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var entry struct {
			Name string `json:"name"`
			OrgID string `json:"org_id"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			continue
		}
		if entry.Name != "" {
			orgStore[entry.Name] = entry.OrgID
		}
	}
	return sc.Err()
}

// certStoreOrg returns the org_id for the given org name, or "" if not found.
func certStoreOrg(name string) string {
	if name == "" {
		return ""
	}
	if err := orgStoreEnsure(); err != nil {
		return ""
	}
	orgStoreMu.Lock()
	defer orgStoreMu.Unlock()
	return orgStore[name]
}

// certStoreRegisterOrg registers a new organization and returns its org_id.
func certStoreRegisterOrg(name, orgID string) (bool, error) {
	if name == "" || orgID == "" {
		return false, nil
	}
	if err := orgStoreEnsure(); err != nil {
		return false, err
	}
	orgStoreMu.Lock()
	defer orgStoreMu.Unlock()
	if _, ok := orgStore[name]; ok {
		return false, nil // already registered
	}
	orgStore[name] = orgID

	entry := map[string]any{
		"name":    name,
		"org_id":  orgID,
		"registered_at": certTimestamp(),
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return false, err
	}
	f, err := os.OpenFile(filepath.Clean(orgStorePath), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600) // #nosec G304
	if err != nil {
		return false, err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		_ = f.Close()
		return false, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return false, err
	}
	if err := f.Close(); err != nil {
		return false, err
	}
	if err := certSyncDir(filepath.Dir(orgStorePath)); err != nil {
		return false, err
	}
	return true, nil
}

// certStoreOrgList returns all registered organization names and IDs.
func certStoreOrgList() []string {
	if err := orgStoreEnsure(); err != nil {
		return nil
	}
	orgStoreMu.Lock()
	defer orgStoreMu.Unlock()
	out := make([]string, 0, len(orgStore))
	for name, id := range orgStore {
		out = append(out, name+"="+id)
	}
	return out
}

// CertificateSummary is a lightweight view for the history list.
type CertificateSummary struct {
	CertificateID           string `json:"certificate_id"`
	Target                  string `json:"target"`
	Grade                   string `json:"grade"`
	Verdict                 string `json:"verdict"`
	RiskScore               int    `json:"risk_score"`
	SignedAt                string `json:"signed_at"`
	ExperimentReference     string `json:"experiment_reference"`
	PreviousCertificateHash string `json:"previous_certificate_hash"`
}

func certStoreSummaries() []CertificateSummary {
	certStoreMu.Lock()
	defer certStoreMu.Unlock()
	out := make([]CertificateSummary, len(certStore))
	for i, c := range certStore {
		out[i] = CertificateSummary{
			CertificateID:           c.CertificateID,
			Target:                  c.Assessment.Target,
			Grade:                   c.Assessment.Grade,
			Verdict:                 c.Assessment.Verdict,
			RiskScore:               c.Assessment.RiskScore,
			SignedAt:                c.SignedAt,
			ExperimentReference:     c.ExperimentReference,
			PreviousCertificateHash: c.PreviousCertificateHash,
		}
	}
	// Sort newest first by SignedAt (defensive; in-memory is already ordered)
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].SignedAt > out[j].SignedAt
	})
	return out
}

// certTimestamp returns an RFC3339 UTC string.
func certTimestamp() string {
	return time.Now().UTC().Format(time.RFC3339)
}

func certSyncDir(dir string) error {
	return fsutil.SyncDir(dir)
}
