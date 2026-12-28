// Package issuer implements signed IssuerStatements: a self-describing
// declaration of an issuer's identity and signing keys, with a history that
// can be verified as a chain.
//
// # The problem it solves
//
// A verifier that pins one public key has to be told, by hand, every time the
// issuer rotates. Until then a rotated certificate is either rejected or
// blindly trusted. An IssuerStatement is the missing middle: the issuer says
// "these are my keys, this one is active, that one is superseded, this one was
// compromised", signs that, and a verifier that pinned the issuer ONCE follows
// every later rotation automatically -- while still refusing a key that was
// marked compromised.
//
// # Chain rules
//
// Each statement has a sequence number and the SHA-256 of the previous
// statement, and is signed by a key that was active in the previous one. That
// makes the history append-only: a statement cannot be edited after the fact,
// reordered, or dropped, and a new key can only be introduced by a statement
// signed with an already-trusted key. Key status only moves forward
// (active -> superseded/compromised), so a compromised key can never come
// back, even in a statement signed by another key.
//
// # Trust
//
// VerifyChain proves a chain is internally consistent. It does NOT say the
// first statement is yours: that comes from pinning its digest or one of its
// keys out of band (the same choice a trust store makes today). A statement is
// optionally anchored in the transparency log, in which case a bundle proves
// it was published and not backdated.
package issuer

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/translog"
)

// Version identifies the statement format. v1 signs newline/pipe-joined
// free text; v2 signs length-prefixed fields, so no field content can ever
// be read as a delimiter. v1 statements verify forever.
const (
	Version   = "sift-issuer/v1"
	VersionV2 = "sift-issuer/v2"
)

func knownVersion(v string) bool { return v == Version || v == VersionV2 }

// KeyStatus is the state of one key in a statement.
type KeyStatus string

const (
	// StatusActive means certificates signed by this key are accepted.
	StatusActive KeyStatus = "active"
	// StatusSuperseded means the key was rotated out in good order. New
	// certificates from it are refused, but old ones stay explainable.
	StatusSuperseded KeyStatus = "superseded"
	// StatusCompromised means the key must not be trusted at all.
	StatusCompromised KeyStatus = "compromised"
)

// Key is one key with its status and optional validity window.
type Key struct {
	Key       string    `json:"key"` // hex Ed25519 public key
	Status    KeyStatus `json:"status"`
	NotBefore string    `json:"not_before,omitempty"` // RFC3339; empty = unbounded
	NotAfter  string    `json:"not_after,omitempty"`
	Note      string    `json:"note,omitempty"`
}

// Statement is one signed declaration of an issuer's key set.
type Statement struct {
	Version      string `json:"version"`
	Issuer       string `json:"issuer"` // display label
	Sequence     int64  `json:"sequence"`
	PreviousHash string `json:"previous_hash,omitempty"` // SHA-256 of the previous statement's Marshal()
	Keys         []Key  `json:"keys"`
	IssuedAt     string `json:"issued_at"` // RFC3339Nano (UTC)
	SignerKey    string `json:"signer_key"`
	Signature    string `json:"signature"`
}

// Proof is a statement plus an optional inclusion proof that it is logged.
type Proof struct {
	Statement Statement        `json:"statement"`
	Bundle    *translog.Bundle `json:"bundle,omitempty"`
}

// signedBytes is the canonical byte string the signer signs. It covers every
// decision field, in a fixed order, so no status or window can be swapped
// after signing.
func (s Statement) signedBytes() []byte {
	if s.Version == VersionV2 {
		return s.signedBytesV2()
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n%s\n%d\n%s\n%s\n", Version, s.Issuer, s.Sequence, s.PreviousHash, s.IssuedAt)
	for _, k := range s.Keys {
		fmt.Fprintf(&b, "%s|%s|%s|%s|%s\n", k.Key, k.Status, k.NotBefore, k.NotAfter, k.Note)
	}
	b.WriteString(s.SignerKey)
	return []byte(b.String())
}

// signedBytesV2 signs every field with its byte length as a prefix. Unlike
// the v1 newline/pipe encoding, free text (issuer, note, key material) can
// never contain a byte sequence that splits differently on the other side.
func (s Statement) signedBytesV2() []byte {
	var b strings.Builder
	field := func(v string) { fmt.Fprintf(&b, "%d:%s", len(v), v) }
	field(s.Version)
	field(s.Issuer)
	field(strconv.FormatInt(s.Sequence, 10))
	field(s.PreviousHash)
	field(s.IssuedAt)
	for _, k := range s.Keys {
		field(k.Key)
		field(string(k.Status))
		field(k.NotBefore)
		field(k.NotAfter)
		field(k.Note)
	}
	field(s.SignerKey)
	return []byte(b.String())
}

// Marshal returns the canonical JSON that is chained and (optionally) logged.
// Field order is fixed by the struct, so this is stable for any parse/print
// round trip, which is what PreviousHash commits to.
func (s Statement) Marshal() []byte {
	b, _ := json.Marshal(s)
	return b
}

// Digest returns the hex SHA-256 of the statement's canonical JSON.
func (s Statement) Digest() string {
	sum := sha256.Sum256(s.Marshal())
	return hex.EncodeToString(sum[:])
}

// Parse decodes a statement.
func Parse(data []byte) (Statement, error) {
	var s Statement
	if err := json.Unmarshal(data, &s); err != nil {
		return Statement{}, fmt.Errorf("issuer: parse statement: %w", err)
	}
	if !knownVersion(s.Version) {
		return Statement{}, fmt.Errorf("issuer: unsupported version %q", s.Version)
	}
	return s, nil
}

// Sign sets the signer and signs the statement with kp. The signer's key must
// already be listed in Keys: a statement never vouches for a key it does not
// declare.
func Sign(kp *attest.Keypair, s Statement) (Statement, error) {
	if kp == nil || len(kp.Private) != ed25519.PrivateKeySize {
		return Statement{}, fmt.Errorf("issuer: signing requires a valid Ed25519 private key")
	}
	s.Version = VersionV2
	s.SignerKey = hex.EncodeToString(kp.Public)
	if s.IssuedAt == "" {
		s.IssuedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	s.Signature = hex.EncodeToString(ed25519.Sign(kp.Private, s.signedBytes()))
	return s, nil
}

// VerifySignature checks the statement's own signature against the key it
// names. It proves the statement is intact, not that the key is trusted.
func (s Statement) VerifySignature() error {
	pub, err := hex.DecodeString(s.SignerKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("issuer: malformed signer key")
	}
	sig, err := hex.DecodeString(s.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("issuer: malformed signature")
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), s.signedBytes(), sig) {
		return fmt.Errorf("issuer: statement signature does not verify")
	}
	return nil
}

// Validate checks a single statement's internal consistency: a known version,
// well-formed unique keys, a listed signer, a valid signature, and a signer
// that is itself active or just being retired.
func (s Statement) Validate() error {
	if !knownVersion(s.Version) {
		return fmt.Errorf("issuer: unsupported version %q", s.Version)
	}
	if s.Sequence < 0 {
		return fmt.Errorf("issuer: negative sequence")
	}
	if _, err := time.Parse(time.RFC3339Nano, s.IssuedAt); err != nil {
		return fmt.Errorf("issuer: bad issued_at: %w", err)
	}
	seen := make(map[string]bool, len(s.Keys))
	for _, k := range s.Keys {
		raw, err := hex.DecodeString(k.Key)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return fmt.Errorf("issuer: malformed key %q", k.Key)
		}
		if seen[k.Key] {
			return fmt.Errorf("issuer: key %s is listed twice", shortKey(k.Key))
		}
		seen[k.Key] = true
		switch k.Status {
		case StatusActive, StatusSuperseded, StatusCompromised:
		default:
			return fmt.Errorf("issuer: unknown key status %q", k.Status)
		}
		for _, w := range []string{k.NotBefore, k.NotAfter} {
			if w == "" {
				continue
			}
			if _, err := time.Parse(time.RFC3339Nano, w); err != nil {
				return fmt.Errorf("issuer: bad validity window %q: %w", w, err)
			}
		}
		if k.NotBefore != "" && k.NotAfter != "" && k.NotBefore > k.NotAfter {
			return fmt.Errorf("issuer: key %s has an empty validity window", shortKey(k.Key))
		}
	}
	if !seen[s.SignerKey] {
		return fmt.Errorf("issuer: signer %s is not listed in the statement", shortKey(s.SignerKey))
	}
	if err := s.VerifySignature(); err != nil {
		return err
	}
	if s.Sequence == 0 && s.PreviousHash != "" {
		return fmt.Errorf("issuer: the first statement cannot have a previous hash")
	}
	if s.Sequence > 0 && s.PreviousHash == "" {
		return fmt.Errorf("issuer: statement %d must chain to a previous statement", s.Sequence)
	}
	return nil
}

// SignerUsable reports whether the statement's signer is active or is one of
// the keys it retires in this statement (a rotation is signed by the key being
// rotated out). Callers must have validated the signature already.
func (s Statement) SignerUsable() bool {
	k, ok := s.Status(s.SignerKey)
	return ok && (k.Status == StatusActive || k.Status == StatusSuperseded)
}

// Status returns the entry for key, if the statement lists it.
func (s Statement) Status(keyHex string) (Key, bool) {
	for _, k := range s.Keys {
		if k.Key == keyHex {
			return k, true
		}
	}
	return Key{}, false
}

// KeyUsableAt reports whether key may be trusted at t. Active keys must be
// inside their validity window. A superseded key explains only signatures made
// before the statement that retired it. A compromised key is never usable.
func (s Statement) KeyUsableAt(keyHex string, t time.Time) bool {
	k, ok := s.Status(keyHex)
	if !ok {
		return false
	}
	switch k.Status {
	case StatusCompromised:
		return false
	case StatusSuperseded:
		// A retired key still explains signatures made before it was
		// retired: those certificates are not invalidated by a rotation.
		// Only new signatures after this statement are refused.
		issued, err := time.Parse(time.RFC3339Nano, s.IssuedAt)
		if err != nil || !t.Before(issued) {
			return false
		}
	}
	return withinWindow(k, t)
}

func withinWindow(k Key, t time.Time) bool {
	if k.NotBefore != "" {
		from, err := time.Parse(time.RFC3339Nano, k.NotBefore)
		if err != nil || t.Before(from) {
			return false
		}
	}
	if k.NotAfter != "" {
		to, err := time.Parse(time.RFC3339Nano, k.NotAfter)
		if err != nil || t.After(to) {
			return false
		}
	}
	return true
}

// VerifyChain validates an ordered, oldest-first chain of statements.
//
// Each statement must be internally valid, chain to its predecessor, and be
// signed by a key the predecessor had active. Key status may only move
// forward: a key that was ever compromised can never be active again, and a
// superseded key cannot be reactivated.
func VerifyChain(chain []Statement) error {
	if len(chain) == 0 {
		return fmt.Errorf("issuer: empty statement chain")
	}
	if err := chain[0].Validate(); err != nil {
		return fmt.Errorf("issuer: statement 0: %w", err)
	}
	if chain[0].Sequence != 0 {
		return fmt.Errorf("issuer: the chain must start at sequence 0, got %d", chain[0].Sequence)
	}
	if !chain[0].SignerUsable() {
		return fmt.Errorf("issuer: statement 0 is not signed by an active key")
	}

	// final status of every key ever seen: compromised is terminal.
	final := make(map[string]KeyStatus)
	for _, k := range chain[0].Keys {
		final[k.Key] = k.Status
	}

	for i := 1; i < len(chain); i++ {
		cur, prev := chain[i], chain[i-1]
		if err := cur.Validate(); err != nil {
			return fmt.Errorf("issuer: statement %d: %w", i, err)
		}
		if cur.Sequence != prev.Sequence+1 {
			return fmt.Errorf("issuer: statement %d has sequence %d, want %d", i, cur.Sequence, prev.Sequence+1)
		}
		if cur.PreviousHash != prev.Digest() {
			return fmt.Errorf("issuer: statement %d does not chain to statement %d", i, i-1)
		}
		issuedAt, err := time.Parse(time.RFC3339Nano, cur.IssuedAt)
		if err != nil {
			return fmt.Errorf("issuer: statement %d: bad issued_at: %w", i, err)
		}
		if !prev.KeyUsableAt(cur.SignerKey, issuedAt) {
			return fmt.Errorf("issuer: statement %d is signed by %s, which was not active in statement %d", i, shortKey(cur.SignerKey), i-1)
		}
		for _, k := range cur.Keys {
			was, seen := final[k.Key]
			if seen {
				switch was {
				case StatusCompromised:
					if k.Status != StatusCompromised {
						return fmt.Errorf("issuer: compromised key %s is reintroduced as %q", shortKey(k.Key), k.Status)
					}
				case StatusSuperseded:
					if k.Status == StatusActive {
						return fmt.Errorf("issuer: superseded key %s is reactivated", shortKey(k.Key))
					}
				}
			}
			final[k.Key] = k.Status
		}
	}
	return nil
}

// KeyUsable reports whether key is active at t according to the LAST statement
// of a chain that VerifyChain has already validated.
func KeyUsable(chain []Statement, keyHex string, t time.Time) bool {
	if len(chain) == 0 {
		return false
	}
	return chain[len(chain)-1].KeyUsableAt(keyHex, t)
}

// Verify checks a statement and, when present, that its bundle proves the
// statement is logged. logKey and witnessKey may be nil to trust the bundle's
// own keys.
func (p Proof) Verify(logKey, witnessKey ed25519.PublicKey) error {
	if err := p.Statement.Validate(); err != nil {
		return err
	}
	if p.Bundle != nil {
		if err := translog.VerifyBundle(*p.Bundle, p.Statement.Marshal(), logKey, witnessKey, false); err != nil {
			return fmt.Errorf("issuer: inclusion proof: %w", err)
		}
		if p.Bundle.Anchor.Kind != "issuer" {
			return fmt.Errorf("issuer: inclusion proof is not an issuer anchor")
		}
	}
	return nil
}

// Logged reports whether the proof carries an inclusion proof.
func (p Proof) Logged() bool { return p.Bundle != nil }

// Trusted reports whether the first statement of a chain is the one the
// verifier pinned: by its digest, or by a key it lists. Passing one of the two
// makes the chain trusted; both empty means it is only self-consistent.
func Trusted(chain []Statement, pinnedDigest, pinnedKey string) bool {
	if len(chain) == 0 {
		return false
	}
	if pinnedDigest != "" && chain[0].Digest() == pinnedDigest {
		return true
	}
	if pinnedKey != "" {
		if _, ok := chain[0].Status(pinnedKey); ok {
			return true
		}
	}
	return pinnedDigest == "" && pinnedKey == ""
}

// PinResult describes what PinTrust changed in a trust store.
type PinResult struct {
	Issuer   string
	Sequence int64
	Added    int
	Removed  int
}

// PinTrust records a verified statement chain in a trust store.
//
// This is what makes a statement useful beyond a single verification: the
// store keeps the issuer's view of every key (status, validity window and the
// statement it came from), so a verifier that pinned the issuer once can keep
// following rotations by re-pinning the published chain instead of copying key
// hex by hand.
//
// The head statement is authoritative: every key it lists replaces what the
// store knew about this lineage, and keys it no longer lists are removed. A
// chain that does not extend what is already pinned is refused, so a rollback
// to an older statement (or a fork at the same sequence) cannot quietly
// un-retire a key.
func PinTrust(store *attest.TrustStore, chain []Statement) (PinResult, error) {
	if store == nil {
		return PinResult{}, fmt.Errorf("issuer: a trust store is required")
	}
	if err := VerifyChain(chain); err != nil {
		return PinResult{}, err
	}
	head := chain[len(chain)-1]
	lineage := chain[0].Digest()

	for _, e := range store.Entries() {
		if e.Lineage != lineage || e.Statement == "" {
			continue
		}
		if e.Sequence > head.Sequence {
			return PinResult{}, fmt.Errorf("issuer: statement %d is older than the pinned statement %d (rollback refused)", head.Sequence, e.Sequence)
		}
		if e.Sequence < 0 || int(e.Sequence) >= len(chain) || chain[e.Sequence].Digest() != e.Statement {
			return PinResult{}, fmt.Errorf("issuer: statement %d does not extend the pinned statement %d (fork refused)", head.Sequence, e.Sequence)
		}
	}

	res := PinResult{Issuer: head.Issuer, Sequence: head.Sequence}
	res.Removed = store.RemoveIf(func(e attest.TrustEntry) bool { return e.Lineage == lineage })

	retired := head.IssuedAt
	for _, k := range head.Keys {
		e := attest.TrustEntry{
			Key:       k.Key,
			Label:     head.Issuer,
			Issuer:    head.Issuer,
			Status:    string(k.Status),
			NotBefore: k.NotBefore,
			NotAfter:  k.NotAfter,
			Lineage:   lineage,
			Sequence:  head.Sequence,
			Statement: head.Digest(),
		}
		if k.Status == StatusSuperseded {
			// A retired key explains only signatures made before retirement,
			// so the retirement time is its effective NotAfter.
			e.NotAfter = earlierTime(k.NotAfter, retired)
		}
		if err := store.Put(e); err != nil {
			return PinResult{}, err
		}
		res.Added++
	}
	return res, nil
}

// earlierTime returns the earlier of two RFC3339 bounds, ignoring empty or
// unparseable ones (a malformed window is refused later, at lookup).
func earlierTime(a, b string) string {
	parse := func(s string) (time.Time, bool) {
		if s == "" {
			return time.Time{}, false
		}
		t, err := time.Parse(time.RFC3339Nano, s)
		return t, err == nil
	}
	ta, oka := parse(a)
	tb, okb := parse(b)
	switch {
	case oka && okb:
		if ta.Before(tb) {
			return a
		}
		return b
	case oka:
		return a
	case okb:
		return b
	default:
		return ""
	}
}

func shortKey(k string) string {
	if len(k) <= 16 {
		return k
	}
	return k[:16] + "…"
}
