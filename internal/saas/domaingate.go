// Package saas holds the multi-tenant control-plane primitives: the domain
// ownership gate that must pass before a tenant can run active tests, the
// quota rules and the badge data. This file is the ownership proof: a tenant
// publishes a token it can only know if it controls the domain, and the
// control plane recomputes that token from (tenant, domain, secret).
package saas

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"strings"
)

const (
	// WellKnownPath is the HTTP proof location, alongside the DNS TXT one.
	WellKnownPath = "/.well-known/sift-verify.txt"
	// TXTPrefix is the DNS TXT record prefix.
	TXTPrefix = "sift-verify="
	// tokenPrefix names the proof format so a stale token is recognisable.
	tokenPrefix = "sift1-"
)

// normalizeDomain lowercases and strips a trailing dot and scheme so the
// DNS form ("bank.uz.") and the URL form ("https://bank.uz/") agree.
func normalizeDomain(domain string) string {
	d := strings.ToLower(strings.TrimSpace(domain))
	if i := strings.Index(d, "://"); i >= 0 {
		d = d[i+3:]
	}
	if i := strings.IndexAny(d, "/?#"); i >= 0 {
		d = d[:i]
	}
	if h, _, ok := strings.Cut(d, ":"); ok {
		d = h
	}
	return strings.TrimSuffix(d, ".")
}

// Token derives the ownership token. It is deterministic (the console shows
// the exact value to publish, the verifier recomputes it), tenant-bound and
// domain-bound: one tenant's token cannot verify another tenant's domain.
func Token(tenantID, domain, secret string) string {
	h := sha256.New()
	h.Write([]byte("sift-domain-verify\x00"))
	h.Write([]byte(strings.TrimSpace(tenantID)))
	h.Write([]byte{0})
	h.Write([]byte(normalizeDomain(domain)))
	h.Write([]byte{0})
	h.Write([]byte(secret))
	return tokenPrefix + hex.EncodeToString(h.Sum(nil)[:16])
}

// TXTRecord is the exact DNS TXT value a tenant publishes.
func TXTRecord(token string) string { return TXTPrefix + token }

// ParseTXT finds the proof among a domain's TXT records (a domain may have
// many unrelated ones) and validates its shape.
func ParseTXT(records []string) (string, bool) {
	for _, rec := range records {
		rec = strings.Trim(strings.TrimSpace(rec), `"`)
		if !strings.HasPrefix(rec, TXTPrefix) {
			continue
		}
		if tok := strings.TrimSpace(strings.TrimPrefix(rec, TXTPrefix)); validToken(tok) {
			return tok, true
		}
	}
	return "", false
}

// ParseWellKnown validates the HTTP proof file body (whitespace tolerated).
func ParseWellKnown(body []byte) (string, bool) {
	s := strings.TrimSpace(string(body))
	s = strings.TrimSpace(strings.TrimPrefix(s, TXTPrefix))
	if !validToken(s) {
		return "", false
	}
	return s, true
}

func validToken(tok string) bool {
	if !strings.HasPrefix(tok, tokenPrefix) {
		return false
	}
	raw := strings.TrimPrefix(tok, tokenPrefix)
	if len(raw) != 32 {
		return false
	}
	_, err := hex.DecodeString(raw)
	return err == nil
}

// Verify compares the published token with the expected one in constant time.
func Verify(published, expected string) bool {
	return subtle.ConstantTimeCompare([]byte(strings.TrimSpace(published)), []byte(strings.TrimSpace(expected))) == 1
}
