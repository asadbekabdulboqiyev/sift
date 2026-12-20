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
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
	"github.com/asadbekabdulboqiyev/sift/internal/fsutil"
	"github.com/asadbekabdulboqiyev/sift/internal/revocation"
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
	revokedStore     map[string]struct{}            // certificate_id -> {}
	revocationProofs map[string]*revocation.Proof   // certificate_id -> signed proof
	revocationMeta   map[string]revocationMetaEntry // certificate_id -> unsigned/proof reason+time
	revokedStoreInit sync.Once
	revokedStoreErr  error

	// Org store: organizations persisted as JSON lines in $SIFT_HOME/orgs.jsonl
	orgStoreMu   sync.Mutex
	orgStorePath string
	orgStore     map[string]string // org_name -> org_id
	orgStoreInit sync.Once
	orgStoreErr  error
)

// revocationMetaEntry is the human-readable part of a revocation record. The
// unsigned dashboard entry and the signed proof both carry it; keeping it
// separately lets status surfaces answer "when/why" even before (or without)
// a portable signed proof.
type revocationMetaEntry struct {
	Reason    string
	RevokedAt string
}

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

// certStoreIssueSigned signs and appends under the store lock. The chain link
// is part of the signed envelope, so it must be known BEFORE signing: assigning
// it afterwards would invalidate the signature of every certificate after the
// first. Signing inside the lock makes the predecessor the signature covers
// exactly the one the store records, even under concurrent issuance.
func certStoreIssueSigned(sign func(prevHash string) (*certificate.Certificate, error)) (*certificate.Certificate, string, error) {
	certStoreMu.Lock()
	defer certStoreMu.Unlock()

	prevHash := ""
	if len(certStoreHash) > 0 {
		prevHash = certStoreHash[0] // newest line's hash
	}
	c, err := sign(prevHash)
	if err != nil {
		return nil, "", err
	}
	return certStoreAppendLocked(*c)
}

// certStoreAppendLocked appends c and returns the stored certificate plus the
// hash of the line that was just written. The caller must hold certStoreMu.
func certStoreAppendLocked(c certificate.Certificate) (*certificate.Certificate, string, error) {
	prevHash := ""
	if len(certStoreHash) > 0 {
		prevHash = certStoreHash[0] // newest line's hash
	}
	if c.PreviousCertificateHash != prevHash {
		return nil, "", fmt.Errorf("certificate chain moved while signing (signed predecessor %q, store head %q)", c.PreviousCertificateHash, prevHash)
	}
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
	revocationProofs = make(map[string]*revocation.Proof)
	revocationMeta = make(map[string]revocationMetaEntry)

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
			CertificateID string            `json:"certificate_id"`
			Reason        string            `json:"reason,omitempty"`
			RevokedAt     string            `json:"revoked_at,omitempty"`
			Proof         *revocation.Proof `json:"proof,omitempty"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			continue
		}
		if entry.CertificateID != "" {
			revokedStore[entry.CertificateID] = struct{}{}
			meta := revocationMeta[entry.CertificateID]
			if entry.Reason != "" {
				meta.Reason = entry.Reason
			}
			if entry.RevokedAt != "" {
				meta.RevokedAt = entry.RevokedAt
			}
			if entry.Proof != nil {
				revocationProofs[entry.CertificateID] = entry.Proof
				if entry.Proof.Statement.Reason != "" {
					meta.Reason = entry.Proof.Statement.Reason
				}
				if entry.Proof.Statement.RevokedAt != "" {
					meta.RevokedAt = entry.Proof.Statement.RevokedAt
				}
			}
			revocationMeta[entry.CertificateID] = meta
		}
	}
	return sc.Err()
}

// revocationStoreSnapshot is one consistent read of the local revocation
// store for an ID: the unsigned local mark, its reason/time, and the signed
// proof when one has been stored. Status helpers verify the proof against
// the artifact before calling it authoritative; the local mark alone is
// already decisive inside this dashboard (same trust posture as the verify
// endpoints).
type revocationStoreSnapshot struct {
	LocalRevoked bool
	Reason       string
	RevokedAt    string
	Proof        *revocation.Proof
}

func certStoreRevocationSnapshot(id string) revocationStoreSnapshot {
	if id == "" {
		return revocationStoreSnapshot{}
	}
	if err := revokedStoreEnsure(); err != nil {
		return revocationStoreSnapshot{}
	}
	revokedStoreMu.Lock()
	defer revokedStoreMu.Unlock()
	_, local := revokedStore[id]
	meta := revocationMeta[id]
	return revocationStoreSnapshot{
		LocalRevoked: local,
		Reason:       meta.Reason,
		RevokedAt:    meta.RevokedAt,
		Proof:        revocationProofs[id],
	}
}

// certStoreIsRevoked returns true if the given certificate ID is revoked.
func certStoreIsRevoked(id string) bool {
	return certStoreRevocationSnapshot(id).LocalRevoked
}

// appendRevokedLineLocked persists one JSONL revocation record. Callers hold
// revokedStoreMu and must only update the in-memory maps after it succeeds:
// the previous order (mark memory first, persist second) left a failed write
// reported as revoked in this process but valid again after a restart.
func appendRevokedLineLocked(line []byte) error {
	f, err := os.OpenFile(filepath.Clean(revokedStorePath), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600) // #nosec G304 -- application-managed revocation store in config home
	if err != nil {
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return certSyncDir(filepath.Dir(revokedStorePath))
}

func ensureRevocationMapsLocked() {
	if revokedStore == nil {
		revokedStore = make(map[string]struct{})
	}
	if revocationProofs == nil {
		revocationProofs = make(map[string]*revocation.Proof)
	}
	if revocationMeta == nil {
		revocationMeta = make(map[string]revocationMetaEntry)
	}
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
	ensureRevocationMapsLocked()
	if _, ok := revokedStore[id]; ok {
		return false, nil // already revoked
	}
	revokedAt := certTimestamp()
	line, err := json.Marshal(map[string]any{
		"certificate_id": id,
		"reason":         reason,
		"revoked_at":     revokedAt,
	})
	if err != nil {
		return false, err
	}
	if err := appendRevokedLineLocked(line); err != nil {
		return false, err
	}
	revokedStore[id] = struct{}{}
	revocationMeta[id] = revocationMetaEntry{Reason: reason, RevokedAt: revokedAt}
	return true, nil
}

// revokedStoreIDs snapshots every locally revoked certificate id, for the
// signed status list.
func revokedStoreIDs() []string {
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

// certStoreRevocationProof returns the signed revocation proof for id, if any.
func certStoreRevocationProof(id string) *revocation.Proof {
	return certStoreRevocationSnapshot(id).Proof
}

// certStoreStoreRevocation persists a signed revocation proof for id. A
// stored proof is also a local revocation: the 360° revoke endpoint stores
// only the proof (no separate unsigned entry), so without this the running
// dashboard kept reporting the report Active until the next restart reloaded
// revoked.jsonl. The first proof wins; repeat calls are no-ops.
func certStoreStoreRevocation(id string, p *revocation.Proof) error {
	if id == "" || p == nil {
		return nil
	}
	if err := revokedStoreEnsure(); err != nil {
		return err
	}
	revokedStoreMu.Lock()
	defer revokedStoreMu.Unlock()
	ensureRevocationMapsLocked()
	if revocationProofs[id] != nil {
		return nil // already stored; revocations are immutable
	}
	line, err := json.Marshal(map[string]any{"certificate_id": id, "proof": p})
	if err != nil {
		return err
	}
	if err := appendRevokedLineLocked(line); err != nil {
		return err
	}
	revocationProofs[id] = p
	revokedStore[id] = struct{}{}
	meta := revocationMeta[id]
	if p.Statement.Reason != "" {
		meta.Reason = p.Statement.Reason
	}
	if p.Statement.RevokedAt != "" {
		meta.RevokedAt = p.Statement.RevokedAt
	}
	revocationMeta[id] = meta
	return nil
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
			Name  string `json:"name"`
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
		"name":          name,
		"org_id":        orgID,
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

// CertificateSummary is a lightweight view for the history list. Revocation
// fields are derived live from the revocation store: the stored certificate
// is frozen at issuance, so without them a revoked certificate is
// indistinguishable from an active one in history (the reported bug).
type CertificateSummary struct {
	CertificateID           string `json:"certificate_id"`
	Target                  string `json:"target"`
	Grade                   string `json:"grade"`
	Verdict                 string `json:"verdict"`
	RiskScore               int    `json:"risk_score"`
	SignedAt                string `json:"signed_at"`
	ExperimentReference     string `json:"experiment_reference"`
	PreviousCertificateHash string `json:"previous_certificate_hash"`
	Revoked                 bool   `json:"revoked"`
	Status                  string `json:"status"`
	Expired                 bool   `json:"expired,omitempty"`
	ExpiringSoon            bool   `json:"expiring_soon,omitempty"`
	ExpiresAt               string `json:"expires_at,omitempty"`
	RevocationReason        string `json:"revocation_reason,omitempty"`
	RevokedAt               string `json:"revoked_at,omitempty"`
	RevocationLogged        bool   `json:"revocation_logged,omitempty"`
	RevocationProofVerified bool   `json:"revocation_proof_verified,omitempty"`
}

func certStoreSummaries() []CertificateSummary {
	// Snapshot first, then resolve revocation without holding certStoreMu:
	// status derivation takes revokedStoreMu, and keeping the lock order
	// one-directional (never certMu -> revokedMu while certMu is held) is
	// what keeps this deadlock-free.
	certs := certStoreList()
	out := make([]CertificateSummary, len(certs))
	for i, c := range certs {
		st := dashboardCertificateRevocationStatus(c)
		out[i] = CertificateSummary{
			CertificateID:           c.CertificateID,
			Target:                  c.Assessment.Target,
			Grade:                   c.Assessment.Grade,
			Verdict:                 c.Assessment.Verdict,
			RiskScore:               c.Assessment.RiskScore,
			SignedAt:                c.SignedAt,
			ExperimentReference:     c.ExperimentReference,
			PreviousCertificateHash: c.PreviousCertificateHash,
			Revoked:                 st.Revoked,
			Status:                  st.Status,
			Expired:                 st.Expired,
			ExpiringSoon:            st.ExpiringSoon,
			ExpiresAt:               st.ExpiresAt,
			RevocationReason:        st.Reason,
			RevokedAt:               st.RevokedAt,
			RevocationLogged:        st.Logged,
			RevocationProofVerified: st.ProofVerified,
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
