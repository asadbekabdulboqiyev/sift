package attest

// v7.go - ss-cert/v7: selective-disclosure attestation.
//
// # Goal
//
// An organization wants to prove a security or capacity claim to a third
// party (a regulator, an insurer, a partner bank) without handing over the
// underlying vulnerability report. v6 can do that only by shipping the whole
// signed certificate. v7 ships a Merkle root plus inclusion proofs for the
// claims that are meant to be public; every other claim stays committed but
// unreadable.
//
// # Tree definition (frozen; an independent implementation must match it)
//
// The leaves are the claims, sorted by (name, value) in byte order. The index
// of a claim is its position in that sorted list. Each claim gets a fresh
// 32-byte random salt, and the leaf *value* fed to the existing Merkle tree is
//
//	preimage(i) = salt || name || 0x00 || value
//
// so a blinded leaf is a SHA-256 digest of keyed material: without the salt,
// and without the name/value, an observer cannot confirm a guessed endpoint
// path or stack trace by hashing it. Names and values must be UTF-8 without a
// NUL byte, which makes the split unambiguous (the salt is fixed-size and the
// first NUL ends the name).
//
// The tree itself is merkle.go's: LeafHash(i, preimage) binds the index,
// NodeHash folds levels, an odd level repeats its last node. Reusing it means
// v7 inherits the index-binding property that closes the CVE-2012-2459 shape
// ambiguity.
//
// # Signed header
//
// The Ed25519 signature covers a fixed byte string, not JSON, so three
// implementations in three languages cannot disagree about whitespace,
// escaping or number formatting:
//
//	"ss-cert/v7\x00" || root_hex || "\x00" || grade || "\x00" ||
//	    decimal(leaf_count) || "\x00" || issuer || "\x00" || created_at
//
// root_hex is lowercase. Every disclosed claim is covered twice: by its
// inclusion proof into the signed root, and (through the root) by the
// signature. The grade, leaf count, issuer and timestamp are covered directly.
//
// # What a verifier checks
//
//   - the format tag, the field shapes and the signature;
//   - key_id equals the embedded public key (KeyIDFor's Ed25519 rule);
//   - every disclosure's proof has exactly the depth the signed leaf count
//     implies, so a proof from a smaller tree cannot be replayed against a
//     larger signed root;
//   - every disclosed leaf recomputes the signed root;
//   - exactly one "grade" claim is disclosed and it equals the signed grade.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"sort"
	"strings"
	"time"
)

// RedactedFormat is the ss-cert/v7 document tag.
const RedactedFormat = "ss-cert/v7"

// redactedDomain prefixes the signed header so a v7 signature can never be
// confused with any other signature this package produces.
const redactedDomain = "ss-cert/v7\x00"

// MaxRedactedLeaves bounds leaf_count: it is signed metadata, and a verifier
// should not accept a tree size that no real audit produces.
const MaxRedactedLeaves = 1 << 24

// maxClaimPart bounds one claim name or value so a hostile report cannot turn
// one leaf into an unbounded allocation.
const maxClaimPart = 16 << 10

// GradeClaim is the claim name that must always be disclosed; the bundle's
// signed grade field is checked against it.
const GradeClaim = "grade"

// Claim is one leaf of a v7 tree: a named assertion.
type Claim struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Disclosure is one selectively disclosed leaf: everything a verifier needs
// to recompute the leaf hash and its path to the root.
type Disclosure struct {
	Name  string   `json:"name"`
	Value string   `json:"value"`
	Index int      `json:"index"`
	Salt  string   `json:"salt"`  // hex, 32 bytes
	Proof []string `json:"proof"` // hex sibling hashes, bottom-up
}

// RedactedBundle is the ss-cert/v7 proof document. It is self-contained: a
// verifier needs the bundle and the trust decision for the embedded key,
// nothing else, and no network.
type RedactedBundle struct {
	Format    string       `json:"format"`
	CreatedAt string       `json:"created_at"` // RFC 3339
	Issuer    string       `json:"issuer"`
	Root      string       `json:"root"` // hex Merkle root
	Grade     string       `json:"grade"`
	LeafCount int          `json:"leaf_count"`
	Disclosed []Disclosure `json:"disclosed"`
	KeyID     string       `json:"key_id"`
	PublicKey string       `json:"public_key"` // hex Ed25519
	Signature string       `json:"signature"`  // hex Ed25519 over RedactedMessage
}

// RedactedOptions carries the non-cryptographic inputs of BuildRedacted.
type RedactedOptions struct {
	// Issuer is the signed issuer name (required).
	Issuer string
	// CreatedAt is the signed timestamp; empty means now (UTC).
	CreatedAt string
	// Rand supplies the salts; nil means crypto/rand. Tests inject it.
	Rand io.Reader
}

// validClaimPart reports whether s is acceptable inside a leaf preimage.
func validClaimPart(s string) error {
	if strings.ContainsRune(s, 0) {
		return errors.New("attest: claim name/value contains a NUL byte")
	}
	if len(s) > maxClaimPart {
		return fmt.Errorf("attest: claim name/value is %d bytes (max %d)", len(s), maxClaimPart)
	}
	return nil
}

// matchesDisclosure reports whether a claim name is selected by pattern:
// the exact name, or a category prefix ("sla" selects "sla:p99").
func matchesDisclosure(name, pattern string) bool {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return false
	}
	return name == pattern || strings.HasPrefix(name, pattern+":")
}

// claimPreimage is salt || name || 0x00 || value.
func claimPreimage(salt []byte, name, value string) []byte {
	out := make([]byte, 0, len(salt)+len(name)+1+len(value))
	out = append(out, salt...)
	out = append(out, name...)
	out = append(out, 0)
	out = append(out, value...)
	return out
}

// ProofDepth is the number of sibling hashes a v7 proof carries for a tree of
// n leaves: ceil(log2(n)), 0 for a single leaf. A verifier must reject a proof
// whose length differs, or a path from a smaller tree could be replayed.
func ProofDepth(n int) int {
	if n <= 1 {
		return 0
	}
	return bits.Len(uint(n - 1))
}

// parseRedactedTime accepts RFC 3339 and requires the canonical UTC form
// (YYYY-MM-DDTHH:MM:SSZ), which every independent verifier can check with a
// plain regex and no date library.
func parseRedactedTime(s string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, err
	}
	if canon := t.UTC().Format(time.RFC3339); canon != s {
		return time.Time{}, fmt.Errorf("not the canonical UTC form %q", canon)
	}
	return t, nil
}

// RedactedMessage returns the exact bytes the bundle signature covers, as
// defined in the file comment. It is exported so that independent
// implementations can compare their construction byte for byte.
func RedactedMessage(b *RedactedBundle) []byte {
	var sb strings.Builder
	sb.WriteString(redactedDomain)
	sb.WriteString(b.Root)
	sb.WriteByte(0)
	sb.WriteString(b.Grade)
	sb.WriteByte(0)
	fmt.Fprintf(&sb, "%d", b.LeafCount)
	sb.WriteByte(0)
	sb.WriteString(b.Issuer)
	sb.WriteByte(0)
	sb.WriteString(b.CreatedAt)
	return []byte(sb.String())
}

// BuildRedacted builds and signs a v7 bundle. disclose lists claim names or
// category prefixes ("grade", "sla", "compliance"); the grade claim is always
// disclosed because the signed grade field is checked against it.
func BuildRedacted(claims []Claim, disclose []string, kp *Keypair, opt RedactedOptions) (*RedactedBundle, error) {
	if kp == nil || len(kp.Private) == 0 {
		return nil, errors.New("attest: redacted bundle needs a signing keypair")
	}
	issuer := strings.TrimSpace(opt.Issuer)
	if issuer == "" {
		return nil, errors.New("attest: redacted bundle needs an issuer")
	}
	if len(claims) == 0 {
		return nil, errors.New("attest: redacted bundle needs at least one claim")
	}
	if len(claims) > MaxRedactedLeaves {
		return nil, fmt.Errorf("attest: %d claims exceeds the %d limit", len(claims), MaxRedactedLeaves)
	}
	createdAt := opt.CreatedAt
	if createdAt == "" {
		createdAt = time.Now().UTC().Format(time.RFC3339)
	}
	at, err := parseRedactedTime(createdAt)
	if err != nil {
		return nil, fmt.Errorf("attest: created_at %q: %w", createdAt, err)
	}
	// Store the canonical UTC form: the signed header compares the string
	// byte for byte, so an offset form would verify in Go but not in the
	// independent verifiers.
	createdAt = at.Format(time.RFC3339)

	// Sort by (name, value): the index of every claim is a function of the
	// claim set alone, so two runs over the same claims address the same leaves.
	sorted := make([]Claim, len(claims))
	copy(sorted, claims)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Name != sorted[j].Name {
			return sorted[i].Name < sorted[j].Name
		}
		return sorted[i].Value < sorted[j].Value
	})

	grades := 0
	salts := make([][]byte, len(sorted))
	leaves := make([][]byte, len(sorted))
	rnd := opt.Rand
	if rnd == nil {
		rnd = rand.Reader
	}
	for i, c := range sorted {
		if c.Name == "" {
			return nil, fmt.Errorf("attest: claim %d has an empty name", i)
		}
		if err := validClaimPart(c.Name); err != nil {
			return nil, err
		}
		if err := validClaimPart(c.Value); err != nil {
			return nil, err
		}
		if c.Name == GradeClaim {
			grades++
		}
		salt := make([]byte, 32)
		if _, err := io.ReadFull(rnd, salt); err != nil {
			return nil, fmt.Errorf("attest: read salt: %w", err)
		}
		salts[i] = salt
		leaves[i] = claimPreimage(salt, c.Name, c.Value)
	}
	if grades != 1 {
		return nil, fmt.Errorf("attest: exactly one %q claim is required, got %d", GradeClaim, grades)
	}

	root := MerkleRoot(leaves)
	b := &RedactedBundle{
		Format:    RedactedFormat,
		CreatedAt: createdAt,
		Issuer:    issuer,
		Root:      hex.EncodeToString(root),
		LeafCount: len(sorted),
		PublicKey: PublicKeyHex(kp.Public),
	}
	for i, c := range sorted {
		if c.Name == GradeClaim {
			b.Grade = c.Value
		}
		if c.Name != GradeClaim && !discloseClaim(c.Name, disclose) {
			continue
		}
		proof, err := MerkleProof(leaves, i)
		if err != nil {
			return nil, err
		}
		b.Disclosed = append(b.Disclosed, Disclosure{
			Name:  c.Name,
			Value: c.Value,
			Index: i,
			Salt:  hex.EncodeToString(salts[i]),
			Proof: hexList(proof),
		})
	}
	b.KeyID = KeyIDFor(kp.Public)
	sig, err := Sign(kp, RedactedMessage(b))
	if err != nil {
		return nil, err
	}
	b.Signature = hex.EncodeToString(sig)
	return b, nil
}

func discloseClaim(name string, patterns []string) bool {
	for _, p := range patterns {
		if matchesDisclosure(name, p) {
			return true
		}
	}
	return false
}

func hexList(in [][]byte) []string {
	out := make([]string, len(in))
	for i := range in {
		out[i] = hex.EncodeToString(in[i])
	}
	return out
}

// parseHexFixed decodes a lowercase hex string of exactly n bytes.
func parseHexFixed(s string, n int) ([]byte, error) {
	if len(s) != 2*n {
		return nil, fmt.Errorf("want %d hex chars, got %d", 2*n, len(s))
	}
	if strings.ToLower(s) != s {
		return nil, errors.New("hex must be lowercase")
	}
	raw, err := hex.DecodeString(s)
	if err != nil {
		return nil, err
	}
	return raw, nil
}

// VerifyRedacted checks a v7 bundle in full: field shapes, the signature,
// and every disclosed inclusion proof against the signed root. It performs no
// trust decision - the caller decides whether the embedded key is the issuer
// it expected (see the CLI's --require-anchor handling).
func VerifyRedacted(b *RedactedBundle) error {
	if b == nil {
		return errors.New("attest: nil redacted bundle")
	}
	if b.Format != RedactedFormat {
		return fmt.Errorf("attest: format %q is not %q", b.Format, RedactedFormat)
	}
	if strings.TrimSpace(b.Issuer) == "" {
		return errors.New("attest: missing issuer")
	}
	if _, err := parseRedactedTime(b.CreatedAt); err != nil {
		return fmt.Errorf("attest: created_at is not canonical RFC 3339 UTC: %w", err)
	}
	root, err := parseHexFixed(b.Root, hashSize)
	if err != nil {
		return fmt.Errorf("attest: root: %w", err)
	}
	if b.LeafCount < 1 || b.LeafCount > MaxRedactedLeaves {
		return fmt.Errorf("attest: leaf_count %d is outside [1, %d]", b.LeafCount, MaxRedactedLeaves)
	}
	if b.Grade == "" {
		return errors.New("attest: missing grade")
	}
	if err := validClaimPart(b.Grade); err != nil {
		return err
	}
	pub, err := parseHexFixed(b.PublicKey, 32)
	if err != nil {
		return fmt.Errorf("attest: public_key: %w", err)
	}
	sig, err := parseHexFixed(b.Signature, 64)
	if err != nil {
		return fmt.Errorf("attest: signature: %w", err)
	}
	if b.KeyID != b.PublicKey {
		return errors.New("attest: key_id does not match the embedded public key")
	}
	if !VerifySig(pub, RedactedMessage(b), sig) {
		return errors.New("attest: bundle signature is invalid")
	}

	if len(b.Disclosed) == 0 {
		return errors.New("attest: no disclosed claims")
	}
	if len(b.Disclosed) > b.LeafCount {
		return fmt.Errorf("attest: %d disclosed claims in a %d-leaf tree", len(b.Disclosed), b.LeafCount)
	}
	depth := ProofDepth(b.LeafCount)
	seen := make(map[int]bool, len(b.Disclosed))
	grades := 0
	for i, d := range b.Disclosed {
		if err := validClaimPart(d.Name); err != nil {
			return err
		}
		if d.Name == "" {
			return fmt.Errorf("attest: disclosure %d has an empty name", i)
		}
		if err := validClaimPart(d.Value); err != nil {
			return err
		}
		if d.Index < 0 || d.Index >= b.LeafCount {
			return fmt.Errorf("attest: disclosure %d index %d is outside [0, %d)", i, d.Index, b.LeafCount)
		}
		if seen[d.Index] {
			return fmt.Errorf("attest: disclosure index %d is repeated", d.Index)
		}
		seen[d.Index] = true
		if len(d.Proof) != depth {
			return fmt.Errorf("attest: disclosure %d has proof depth %d, want %d for %d leaves", i, len(d.Proof), depth, b.LeafCount)
		}
		salt, err := parseHexFixed(d.Salt, 32)
		if err != nil {
			return fmt.Errorf("attest: disclosure %d salt: %w", i, err)
		}
		proof := make([][]byte, len(d.Proof))
		for j, s := range d.Proof {
			node, err := parseHexFixed(s, hashSize)
			if err != nil {
				return fmt.Errorf("attest: disclosure %d proof[%d]: %w", i, j, err)
			}
			proof[j] = node
		}
		leaf := claimPreimage(salt, d.Name, d.Value)
		if !VerifyProof(root, leaf, d.Index, proof) {
			return fmt.Errorf("attest: disclosure %d (%s) is not committed by the signed root", i, d.Name)
		}
		if d.Name == GradeClaim {
			grades++
			if d.Value != b.Grade {
				return fmt.Errorf("attest: disclosed grade %q differs from the signed grade %q", d.Value, b.Grade)
			}
		}
	}
	if grades != 1 {
		return fmt.Errorf("attest: exactly one disclosed %q claim is required, got %d", GradeClaim, grades)
	}
	return nil
}

// IsRedactedBundle reports whether raw JSON is an ss-cert/v7 document, so a
// CLI can route it before trying the v6 parser.
func IsRedactedBundle(raw []byte) bool {
	var head struct {
		Format string `json:"format"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return false
	}
	return head.Format == RedactedFormat
}
