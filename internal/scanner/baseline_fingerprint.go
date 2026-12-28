package scanner

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"regexp"
	"strings"
)

var (
	volatileUUIDRE = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	volatileHexRE  = regexp.MustCompile(`[0-9a-fA-F]{8,}`)
	volatileNumRE  = regexp.MustCompile(`\d{2,}`)
	spaceRE        = regexp.MustCompile(`\s+`)
)

// ResponseFingerprint captures the stable shape of an HTTP response so noisy,
// randomized endpoints can be detected before differential vuln checks.
type ResponseFingerprint struct {
	Status         int     `json:"status"`
	Entropy        float64 `json:"entropy"`
	StructuralHash string  `json:"structural_hash"`
	Length         int     `json:"length"`
}

// FingerprintResponse builds a baseline fingerprint from a status code and body.
func FingerprintResponse(status int, body []byte) ResponseFingerprint {
	return ResponseFingerprint{
		Status:         status,
		Entropy:        ShannonEntropy(body),
		StructuralHash: StructuralDigest(body),
		Length:         len(body),
	}
}

// ShannonEntropy returns the Shannon entropy of body in bits per byte (0..8).
// Empty bodies return 0.
func ShannonEntropy(body []byte) float64 {
	if len(body) == 0 {
		return 0
	}
	var freq [256]int
	for _, b := range body {
		freq[b]++
	}
	n := float64(len(body))
	ent := 0.0
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

// StructuralDigest normalizes volatile tokens (UUIDs, hex blobs, long numbers)
// and collapses whitespace before hashing. Two responses with the same
// structure but different random values produce the same digest.
func StructuralDigest(body []byte) string {
	if len(body) == 0 {
		return sha256Hex(nil)
	}
	s := string(body)
	s = volatileUUIDRE.ReplaceAllString(s, "<uuid>")
	s = volatileHexRE.ReplaceAllString(s, "<hex>")
	s = volatileNumRE.ReplaceAllString(s, "<num>")
	s = spaceRE.ReplaceAllString(strings.TrimSpace(s), " ")
	return sha256Hex([]byte(s))
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// StructuralDistance returns a coarse structural difference ratio in [0,1].
// 0 means identical structure, 1 means completely different.
func StructuralDistance(a, b ResponseFingerprint) float64 {
	if a.StructuralHash == b.StructuralHash {
		// Still allow status drift to matter.
		if a.Status == b.Status {
			return 0
		}
		return 0.25
	}
	// Different structure: scale by length delta as a secondary signal.
	denom := a.Length
	if b.Length > denom {
		denom = b.Length
	}
	if denom == 0 {
		return 0
	}
	diff := a.Length - b.Length
	if diff < 0 {
		diff = -diff
	}
	r := float64(diff) / float64(denom)
	if r < 0.35 {
		r = 0.35
	}
	if r > 1 {
		r = 1
	}
	return r
}

// NoisyBaseline describes why a baseline is too unstable for differential
// vulnerability checks.
type NoisyBaseline struct {
	Noisy  bool
	Reason string
}

// EvaluateBaseline compares two baseline fingerprints taken from the same
// endpoint without any attack payload. It flags noisy/randomized endpoints so
// differential probes can fail closed instead of reporting false positives.
func EvaluateBaseline(a, b ResponseFingerprint) NoisyBaseline {
	if a.Status != b.Status {
		return NoisyBaseline{Noisy: true, Reason: "status fluctuates across baseline samples"}
	}
	// High-entropy bodies that also change structure are usually random/session
	// noise (CSRF tokens, timestamps, random IDs not normalized).
	if a.StructuralHash != b.StructuralHash {
		dist := StructuralDistance(a, b)
		ent := a.Entropy
		if b.Entropy > ent {
			ent = b.Entropy
		}
		if dist >= 0.35 && ent >= 4.5 {
			return NoisyBaseline{Noisy: true, Reason: "response structure is volatile across baseline samples"}
		}
		if dist >= 0.80 {
			return NoisyBaseline{Noisy: true, Reason: "response body differs materially across baseline samples"}
		}
	}
	return NoisyBaseline{}
}
