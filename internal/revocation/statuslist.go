// statuslist.go - the offline answer to "is this artifact revoked?".
//
// A certificate carries a revocation proof only after it was revoked and the
// proof was attached; offline, a reader otherwise cannot tell an active
// artifact from one that was never checked. A status list is the CRL answer:
// the issuer publishes one signed, timestamped set of revoked ids, the
// operator carries it to the offline machine, and the verifier can then say
// "not revoked as of <issued_at>" or "revoked" with no network at all.
//
// It is a snapshot, not a live oracle. issued_at is inside the signed payload,
// so a stale list cannot claim to be fresh; the reader decides how stale is
// acceptable. The signature is checked against the artifact's own issuer key,
// so a list cannot speak for an issuer it does not belong to.

package revocation

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

// StatusListVersion identifies the status-list format.
const StatusListVersion = "sift-status/v1"

// StatusList is one issuer-signed snapshot of every revoked artifact id.
type StatusList struct {
	Version   string   `json:"version"`
	IssuerKey string   `json:"issuer_key"` // hex Ed25519 public key
	IssuedAt  string   `json:"issued_at"`  // RFC3339Nano (UTC)
	Revoked   []string `json:"revoked"`    // sorted, unique artifact ids
	Signature string   `json:"signature"`
}

// StatusListSignedBytes is the canonical byte string the issuer signs. The ids
// are sorted and unique by construction, so the same set always signs the same
// bytes regardless of the order it was collected in.
func (l StatusList) signedBytes() []byte {
	return []byte(StatusListVersion + "\n" +
		l.IssuerKey + "\n" +
		l.IssuedAt + "\n" +
		strings.Join(l.Revoked, "\n"))
}

// SignStatusList creates a status list for ids, signed with kp.
func SignStatusList(kp *attest.Keypair, ids []string, now time.Time) (StatusList, error) {
	if kp == nil || len(kp.Private) != ed25519.PrivateKeySize {
		return StatusList{}, fmt.Errorf("revocation: signing a status list requires a valid Ed25519 private key")
	}
	clean := make([]string, 0, len(ids))
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		clean = append(clean, id)
	}
	sort.Strings(clean)
	l := StatusList{
		Version:   StatusListVersion,
		IssuerKey: hex.EncodeToString(kp.Public),
		IssuedAt:  now.UTC().Format(time.RFC3339Nano),
		Revoked:   clean,
	}
	l.Signature = hex.EncodeToString(ed25519.Sign(kp.Private, l.signedBytes()))
	return l, nil
}

// ParseStatusList decodes a status list and checks its shape, including that
// the id set is canonical (sorted and unique): a non-canonical list would not
// be the bytes that were signed.
func ParseStatusList(data []byte) (StatusList, error) {
	var l StatusList
	if err := json.Unmarshal(data, &l); err != nil {
		return StatusList{}, fmt.Errorf("revocation: parse status list: %w", err)
	}
	if l.Version != StatusListVersion {
		return StatusList{}, fmt.Errorf("revocation: unsupported status-list version %q", l.Version)
	}
	if _, err := l.issuedAtTime(); err != nil {
		return StatusList{}, err
	}
	for i, id := range l.Revoked {
		if strings.TrimSpace(id) == "" {
			return StatusList{}, fmt.Errorf("revocation: status list has an empty id")
		}
		if i > 0 && id <= l.Revoked[i-1] {
			return StatusList{}, fmt.Errorf("revocation: status list ids are not sorted and unique")
		}
	}
	return l, nil
}

// VerifySignature checks the list's own signature against the key it names. It
// proves the list is intact, not that the key was authorized.
func (l StatusList) VerifySignature() error {
	pub, err := hex.DecodeString(l.IssuerKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("revocation: malformed status-list issuer key")
	}
	sig, err := hex.DecodeString(l.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("revocation: malformed status-list signature")
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), l.signedBytes(), sig) {
		return fmt.Errorf("revocation: status-list signature does not verify")
	}
	return nil
}

// IsRevoked reports whether id appears in the list.
func (l StatusList) IsRevoked(id string) bool {
	id = strings.TrimSpace(id)
	i := sort.SearchStrings(l.Revoked, id)
	return i < len(l.Revoked) && l.Revoked[i] == id
}

// IssuedAtTime returns the signed timestamp of the snapshot.
func (l StatusList) IssuedAtTime() (time.Time, error) { return l.issuedAtTime() }

func (l StatusList) issuedAtTime() (time.Time, error) {
	ts, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(l.IssuedAt))
	if err != nil {
		return time.Time{}, fmt.Errorf("revocation: status-list issued_at %q is not RFC3339: %w", l.IssuedAt, err)
	}
	return ts.UTC(), nil
}
