package urlcheck

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// SignedVerdict is a URL-check result bundled with its signature metadata.
type SignedVerdict struct {
	Kind              string   `json:"kind"` // "sift-url-safety-verdict"
	Version           string   `json:"version"`
	VerdictID         string   `json:"verdict_id"`
	IssuedAt          string   `json:"issued_at"`
	NormalizedURL     string   `json:"normalized_url"`
	FinalURL          string   `json:"final_url,omitempty"`
	Host              string   `json:"host,omitempty"`
	Verdict           string   `json:"verdict"`
	RiskLevel         string   `json:"risk_level"`
	RiskScore         int      `json:"risk_score"`
	Summary           string   `json:"summary"`
	SimpleSummary     string   `json:"simple_summary,omitempty"`
	ImpersonatedBrand string   `json:"impersonated_brand,omitempty"`
	OfficialDomain    string   `json:"official_domain,omitempty"`
	Signals           []string `json:"signals,omitempty"`
	Recommendations   []string `json:"recommendations,omitempty"`
	ChecksDigest      string   `json:"checks_digest"`
	PublicKeyHex      string   `json:"public_key_hex"`
	Signature         string   `json:"signature"`
}

// SignedVerdictVerifyResult reports whether a SignedVerdict is authentic.
type SignedVerdictVerifyResult struct {
	OK            bool     `json:"ok"`
	Kind          string   `json:"kind,omitempty"`
	VerdictID     string   `json:"verdict_id,omitempty"`
	Verdict       string   `json:"verdict,omitempty"`
	RiskLevel     string   `json:"risk_level,omitempty"`
	RiskScore     int      `json:"risk_score,omitempty"`
	NormalizedURL string   `json:"normalized_url,omitempty"`
	IssuedAt      string   `json:"issued_at,omitempty"`
	Errors        []string `json:"errors,omitempty"`
}

// SignResult signs a URL-check result with the key at keyPath.
func SignResult(r Result, keyPath string) (SignedVerdict, error) {
	pub, priv, err := loadOrCreateEd25519Key(keyPath)
	if err != nil {
		return SignedVerdict{}, err
	}
	checksJSON, _ := json.Marshal(r.Checks)
	sum := sha256.Sum256(checksJSON)
	v := SignedVerdict{
		Kind:              "sift-url-safety-verdict",
		Version:           "1",
		VerdictID:         "urlv_" + hex.EncodeToString(sum[:8]) + fmt.Sprintf("%d", time.Now().Unix()),
		IssuedAt:          time.Now().UTC().Format(time.RFC3339),
		NormalizedURL:     r.NormalizedURL,
		FinalURL:          r.FinalURL,
		Host:              r.Host,
		Verdict:           r.Verdict,
		RiskLevel:         r.RiskLevel,
		RiskScore:         r.RiskScore,
		Summary:           r.Summary,
		SimpleSummary:     r.SimpleSummary,
		ImpersonatedBrand: r.ImpersonatedBrand,
		OfficialDomain:    r.OfficialDomain,
		Signals:           r.Signals,
		Recommendations:   r.Recommendations,
		ChecksDigest:      hex.EncodeToString(sum[:]),
		PublicKeyHex:      hex.EncodeToString(pub),
	}
	canon, err := canonicalVerdictBytes(v)
	if err != nil {
		return SignedVerdict{}, err
	}
	sig := ed25519.Sign(priv, canon)
	v.Signature = hex.EncodeToString(sig)
	return v, nil
}

// VerifySignedVerdict checks the signature and payload integrity of v.
func VerifySignedVerdict(v SignedVerdict) SignedVerdictVerifyResult {
	res := SignedVerdictVerifyResult{Kind: v.Kind, VerdictID: v.VerdictID, Verdict: v.Verdict, RiskLevel: v.RiskLevel, RiskScore: v.RiskScore, NormalizedURL: v.NormalizedURL, IssuedAt: v.IssuedAt}
	if v.Kind != "sift-url-safety-verdict" {
		res.Errors = append(res.Errors, "invalid verdict kind")
	}
	if v.Version == "" {
		res.Errors = append(res.Errors, "missing version")
	}
	if v.VerdictID == "" {
		res.Errors = append(res.Errors, "missing verdict_id")
	}
	if v.NormalizedURL == "" {
		res.Errors = append(res.Errors, "missing normalized_url")
	}
	if v.Signature == "" {
		res.Errors = append(res.Errors, "missing signature")
	}
	pub, err := hex.DecodeString(v.PublicKeyHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		res.Errors = append(res.Errors, "invalid public_key_hex")
	}
	sig, err := hex.DecodeString(v.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		res.Errors = append(res.Errors, "invalid signature encoding")
	}
	if len(res.Errors) > 0 {
		return res
	}
	canon, err := canonicalVerdictBytes(v)
	if err != nil {
		res.Errors = append(res.Errors, "canonicalization failed")
		return res
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), canon, sig) {
		res.Errors = append(res.Errors, "signature verification failed: verdict was modified or signature is invalid")
		return res
	}
	res.OK = true
	return res
}

func canonicalVerdictBytes(v SignedVerdict) ([]byte, error) {
	v.Signature = ""
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var m any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return json.Marshal(m)
}

func loadOrCreateEd25519Key(path string) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	if path == "" {
		return nil, nil, errors.New("empty key path")
	}
	// #nosec G304 -- path is the operator-configured signing key location.
	if b, err := os.ReadFile(path); err == nil {
		return parseEd25519PrivateKeyPEM(b)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		return nil, nil, err
	}
	return pub, priv, nil
}

func parseEd25519PrivateKeyPEM(b []byte) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, nil, errors.New("invalid PEM key")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, nil, err
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, nil, errors.New("not ed25519 key")
	}
	pub := priv.Public().(ed25519.PublicKey)
	return pub, priv, nil
}
