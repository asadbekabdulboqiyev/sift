package license

// license.go - offline Enterprise license verification.
//
// A sift.lic is a JSON document signed with Ed25519 by the vendor key. It
// names the licensed organization, the plan, the feature set and the validity
// window. Verification is entirely local: parse, check the signature against a
// *pinned* vendor public key, check the window. There is no phone-home, no
// revocation lookup and no network call anywhere in this file - an air-gapped
// bank can activate and verify a license with the cable unplugged.
//
// The signed bytes are a fixed concatenation, not JSON, so a re-encoded or
// re-ordered document does not change the meaning of the signature:
//
//	"sift-license/v1\0" license_id "\0" tenant "\0" plan "\0"
//	                  sorted(features,",") "\0" issued_at "\0" not_before "\0"
//	                  not_after "\0" decimal(max_rps)
//
// The public key is embedded in the document; trust comes from pinning the
// vendor key (SIFT_LICENSE_PUBKEY or $SIFT_HOME/license/trusted-keys.json). An
// unpinned key is never trusted, so a self-signed license cannot unlock
// anything.

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
)

// Format is the license document tag.
const Format = "sift-license/v1"

// Feature names one Enterprise capability the gate can ask about.
type Feature string

// The Enterprise features a license can unlock.
const (
	FeatureISO8583  Feature = "iso8583"
	FeatureShield   Feature = "shield"
	FeatureQuorum   Feature = "quorum"
	FeatureCBUUZ    Feature = "cbu-uz"
	FeatureSSO      Feature = "sso"
	FeatureTranslog Feature = "translog"
)

// AllFeatures is the closed set; a license naming anything else is invalid.
var AllFeatures = []Feature{
	FeatureISO8583, FeatureShield, FeatureQuorum, FeatureCBUUZ, FeatureSSO, FeatureTranslog,
}

// ParseFeature validates a feature name.
func ParseFeature(s string) (Feature, bool) {
	f := Feature(strings.ToLower(strings.TrimSpace(s)))
	for _, known := range AllFeatures {
		if f == known {
			return f, true
		}
	}
	return "", false
}

// Sentinel errors.
var (
	ErrNoLicense    = errors.New("license: no sift.lic found")
	ErrFormat       = errors.New("license: not a sift-license/v1 document")
	ErrNoTrustedKey = errors.New("license: no trusted vendor key is pinned")
	ErrBadSignature = errors.New("license: signature is invalid")
	ErrExpired      = errors.New("license: expired")
	ErrNotYetValid  = errors.New("license: not valid yet")
	ErrEnvKey       = errors.New("license: SIFT_LICENSE_PUBKEY is not a hex Ed25519 key")
)

// License is the signed document.
type License struct {
	Format    string   `json:"format"`
	LicenseID string   `json:"license_id"`
	Tenant    string   `json:"tenant"`
	Plan      string   `json:"plan"`
	Features  []string `json:"features"`
	IssuedAt  string   `json:"issued_at"`
	NotBefore string   `json:"not_before,omitempty"`
	NotAfter  string   `json:"not_after"`
	MaxRPS    int      `json:"max_rps,omitempty"`
	PublicKey string   `json:"public_key"`
	Signature string   `json:"signature"`
}

// sortedFeatures normalises the feature list: lowercase, deduplicated, sorted.
// The signature covers this form, so the order in the file is irrelevant.
func sortedFeatures(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, f := range in {
		f = strings.ToLower(strings.TrimSpace(f))
		if f == "" || seen[f] {
			continue
		}
		seen[f] = true
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

// Message is the exact byte string the signature covers.
func Message(l *License) []byte {
	var sb strings.Builder
	sb.WriteString(Format)
	sb.WriteByte(0)
	sb.WriteString(l.LicenseID)
	sb.WriteByte(0)
	sb.WriteString(l.Tenant)
	sb.WriteByte(0)
	sb.WriteString(l.Plan)
	sb.WriteByte(0)
	sb.WriteString(strings.Join(sortedFeatures(l.Features), ","))
	sb.WriteByte(0)
	sb.WriteString(l.IssuedAt)
	sb.WriteByte(0)
	sb.WriteString(l.NotBefore)
	sb.WriteByte(0)
	sb.WriteString(l.NotAfter)
	sb.WriteByte(0)
	sb.WriteString(strconv.Itoa(l.MaxRPS))
	return []byte(sb.String())
}

// Parse decodes and shape-checks a license document (no trust decision).
func Parse(raw []byte) (*License, error) {
	var l License
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&l); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	if l.Format != Format {
		return nil, fmt.Errorf("%w: format %q", ErrFormat, l.Format)
	}
	for name, v := range map[string]string{
		"license_id": l.LicenseID, "tenant": l.Tenant, "plan": l.Plan,
		"issued_at": l.IssuedAt, "not_after": l.NotAfter, "public_key": l.PublicKey, "signature": l.Signature,
	} {
		if strings.TrimSpace(v) == "" {
			return nil, fmt.Errorf("%w: %s is missing", ErrFormat, name)
		}
	}
	if _, err := hex.DecodeString(l.PublicKey); err != nil || len(l.PublicKey) != 64 {
		return nil, fmt.Errorf("%w: public_key must be 32 hex-encoded bytes", ErrFormat)
	}
	if _, err := hex.DecodeString(l.Signature); err != nil || len(l.Signature) != 128 {
		return nil, fmt.Errorf("%w: signature must be 64 hex-encoded bytes", ErrFormat)
	}
	if l.MaxRPS < 0 {
		return nil, fmt.Errorf("%w: max_rps is negative", ErrFormat)
	}
	for _, f := range l.Features {
		if _, ok := ParseFeature(f); !ok {
			return nil, fmt.Errorf("%w: unknown feature %q", ErrFormat, f)
		}
	}
	for name, v := range map[string]string{"issued_at": l.IssuedAt, "not_after": l.NotAfter, "not_before": l.NotBefore} {
		if v == "" {
			continue
		}
		if _, err := time.Parse(time.RFC3339, v); err != nil {
			return nil, fmt.Errorf("%w: %s is not RFC 3339", ErrFormat, name)
		}
	}
	return &l, nil
}

// Verify checks the signature against the pinned keys and the validity
// window. It returns nil only for a trusted, unexpired license.
func Verify(l *License, trusted []ed25519.PublicKey, now time.Time) error {
	if l == nil {
		return ErrFormat
	}
	pub, err := hex.DecodeString(l.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: malformed public key", ErrFormat)
	}
	sig, err := hex.DecodeString(l.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: malformed signature", ErrFormat)
	}
	if len(trusted) == 0 {
		return ErrNoTrustedKey
	}
	pinned := false
	for _, k := range trusted {
		if k.Equal(ed25519.PublicKey(pub)) {
			pinned = true
			break
		}
	}
	if !pinned {
		return fmt.Errorf("%w: the license key %s is not pinned", ErrNoTrustedKey, l.PublicKey)
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), Message(l), sig) {
		return ErrBadSignature
	}
	if l.NotBefore != "" {
		nb, err := time.Parse(time.RFC3339, l.NotBefore)
		if err != nil {
			return fmt.Errorf("%w: not_before", ErrFormat)
		}
		if now.Before(nb) {
			return fmt.Errorf("%w (from %s)", ErrNotYetValid, l.NotBefore)
		}
	}
	na, err := time.Parse(time.RFC3339, l.NotAfter)
	if err != nil {
		return fmt.Errorf("%w: not_after", ErrFormat)
	}
	if !now.Before(na) {
		return fmt.Errorf("%w (at %s)", ErrExpired, l.NotAfter)
	}
	return nil
}

// Status is the human/machine answer of `sift license status`.
type Status struct {
	Present   bool     `json:"present"`
	Valid     bool     `json:"valid"`
	Trusted   bool     `json:"trusted"`
	Reason    string   `json:"reason,omitempty"`
	LicenseID string   `json:"license_id,omitempty"`
	Tenant    string   `json:"tenant,omitempty"`
	Plan      string   `json:"plan,omitempty"`
	Features  []string `json:"features,omitempty"`
	NotAfter  string   `json:"not_after,omitempty"`
	DaysLeft  int      `json:"days_left,omitempty"`
	Source    string   `json:"source,omitempty"`
}

// Enabled reports whether the feature is unlocked by this status.
func (s Status) Enabled(f Feature) bool {
	if !s.Valid {
		return false
	}
	for _, have := range s.Features {
		if have == string(f) {
			return true
		}
	}
	return false
}

// Check evaluates one license document against the pinned keys and the clock.
// It never returns an error: every failure is a reason in the status.
func Check(raw []byte, trusted []ed25519.PublicKey, now time.Time) Status {
	st := Status{Present: len(raw) > 0}
	if !st.Present {
		st.Reason = ErrNoLicense.Error()
		return st
	}
	l, err := Parse(raw)
	if err != nil {
		st.Reason = err.Error()
		return st
	}
	st.LicenseID, st.Tenant, st.Plan, st.NotAfter = l.LicenseID, l.Tenant, l.Plan, l.NotAfter
	st.Features = sortedFeatures(l.Features)
	if na, err := time.Parse(time.RFC3339, l.NotAfter); err == nil {
		st.DaysLeft = int(na.Sub(now).Hours() / 24)
		if st.DaysLeft < 0 {
			st.DaysLeft = 0
		}
	}
	if err := Verify(l, trusted, now); err != nil {
		st.Reason = err.Error()
		return st
	}
	st.Valid, st.Trusted = true, true
	return st
}

// DefaultDir is where an activated license lives.
func DefaultDir() string { return filepath.Join(authz.ConfigHome(), "license") }

// DefaultPath is the active license file.
func DefaultPath() string { return filepath.Join(DefaultDir(), "sift.lic") }

// EnvLicense and EnvPublicKey name the environment overrides.
const (
	EnvLicense    = "SIFT_LICENSE"
	EnvLicenseKey = "SIFT_LICENSE_KEY"
	EnvPublicKey  = "SIFT_LICENSE_PUBKEY"
)

// Load reads the license from env (raw JSON) or the active file.
func Load() (raw []byte, source string, err error) {
	for _, name := range []string{EnvLicense, EnvLicenseKey} {
		if v := strings.TrimSpace(os.Getenv(name)); v != "" {
			return []byte(v), "env", nil
		}
	}
	data, err := os.ReadFile(DefaultPath()) // #nosec G304 -- fixed path under SIFT_HOME
	if err != nil {
		return nil, "", fmt.Errorf("%w: %s", ErrNoLicense, DefaultPath())
	}
	return data, "file", nil
}

// TrustedFromEnv parses SIFT_LICENSE_PUBKEY (comma-separated hex keys).
func TrustedFromEnv() ([]ed25519.PublicKey, error) {
	raw := strings.TrimSpace(os.Getenv(EnvPublicKey))
	if raw == "" {
		return nil, nil
	}
	var out []ed25519.PublicKey
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		key, err := hex.DecodeString(part)
		if err != nil || len(key) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: %q", ErrEnvKey, part)
		}
		out = append(out, ed25519.PublicKey(key))
	}
	return out, nil
}

// ParseTrustedKeys accepts a JSON array of hex keys, a JSON object with a
// "keys" array, or one hex key per line.
func ParseTrustedKeys(raw []byte) ([]ed25519.PublicKey, error) {
	text := strings.TrimSpace(string(raw))
	var hexKeys []string
	if strings.HasPrefix(text, "[") || strings.HasPrefix(text, "{") {
		var arr []string
		if err := json.Unmarshal(raw, &arr); err != nil {
			var doc struct {
				Keys []string `json:"keys"`
			}
			if err2 := json.Unmarshal(raw, &doc); err2 != nil {
				return nil, fmt.Errorf("license: trusted keys: %v", err)
			}
			arr = doc.Keys
		}
		hexKeys = arr
	} else {
		for _, line := range strings.Split(text, "\n") {
			if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
				hexKeys = append(hexKeys, line)
			}
		}
	}
	var out []ed25519.PublicKey
	for _, h := range hexKeys {
		key, err := hex.DecodeString(strings.TrimSpace(h))
		if err != nil || len(key) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("license: trusted key %q is not a hex Ed25519 key", h)
		}
		out = append(out, ed25519.PublicKey(key))
	}
	return out, nil
}

// TrustedKeys resolves the pinned vendor keys from the environment and
// $SIFT_HOME/license/trusted-keys.json. An unreadable file is an error: a
// silently ignored trust store would be a security surprise.
func TrustedKeys() ([]ed25519.PublicKey, error) {
	keys, err := TrustedFromEnv()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(DefaultDir(), "trusted-keys.json")) // #nosec G304 -- fixed path under SIFT_HOME
	if err == nil {
		fileKeys, perr := ParseTrustedKeys(data)
		if perr != nil {
			return nil, perr
		}
		keys = append(keys, fileKeys...)
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return keys, nil
}

// StatusNow resolves the current license state with the pinned keys.
func StatusNow(now time.Time) (Status, error) {
	trusted, err := TrustedKeys()
	if err != nil {
		return Status{}, err
	}
	raw, source, err := Load()
	if err != nil {
		return Status{Present: false, Reason: err.Error()}, nil
	}
	st := Check(raw, trusted, now)
	st.Source = source
	return st, nil
}

// Activate verifies src and copies it to dstDir/sift.lic. It refuses an
// invalid or untrusted document, so the active license is always one that
// status will accept.
func Activate(srcPath string, trusted []ed25519.PublicKey, dstDir string, now time.Time) (string, error) {
	raw, err := os.ReadFile(filepath.Clean(srcPath)) // #nosec G304 -- operator-selected license file
	if err != nil {
		return "", fmt.Errorf("license: read %s: %w", srcPath, err)
	}
	l, err := Parse(raw)
	if err != nil {
		return "", err
	}
	if err := Verify(l, trusted, now); err != nil {
		return "", err
	}
	if err := os.MkdirAll(dstDir, 0o700); err != nil {
		return "", fmt.Errorf("license: create %s: %w", dstDir, err)
	}
	dst := filepath.Join(dstDir, "sift.lic")
	if err := os.WriteFile(dst, raw, 0o600); err != nil { // #nosec G306,G703 -- fixed name inside the operator's SIFT_HOME
		return "", fmt.Errorf("license: write %s: %w", dst, err)
	}
	return dst, nil
}
