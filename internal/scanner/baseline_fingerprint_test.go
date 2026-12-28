package scanner

import "testing"

func TestShannonEntropy(t *testing.T) {
	if got := ShannonEntropy(nil); got != 0 {
		t.Fatalf("empty entropy=%v", got)
	}
	low := ShannonEntropy([]byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"))
	high := ShannonEntropy([]byte("aZ9!kL2@mN#pQ4$rS6%tU8^vW0&xY1*"))
	if !(low < high) {
		t.Fatalf("expected low < high, got low=%f high=%f", low, high)
	}
	if high < 3.5 {
		t.Fatalf("expected high entropy for mixed bytes, got %f", high)
	}
}

func TestStructuralDigestIgnoresVolatileTokens(t *testing.T) {
	a := StructuralDigest([]byte(`{"id":12345,"ts":"2026-12-24T10:00:00Z","token":"abcdef1234567890"}`))
	b := StructuralDigest([]byte(`{"id":99999,"ts":"2026-12-24T10:00:05Z","token":"ffffeeeeddddcccc"}`))
	if a != b {
		t.Fatalf("same structure should hash equal: %s != %s", a, b)
	}
	c := StructuralDigest([]byte(`{"id":1,"role":"admin"}`))
	if a == c {
		t.Fatalf("different structure should hash differently")
	}
}

func TestEvaluateBaselineStable(t *testing.T) {
	a := FingerprintResponse(200, []byte("<html><body>OK</body></html>"))
	b := FingerprintResponse(200, []byte("<html><body>OK</body></html>"))
	n := EvaluateBaseline(a, b)
	if n.Noisy {
		t.Fatalf("stable baseline flagged noisy: %s", n.Reason)
	}
}

func TestEvaluateBaselineStatusFlap(t *testing.T) {
	a := FingerprintResponse(200, []byte("ok"))
	b := FingerprintResponse(500, []byte("ok"))
	n := EvaluateBaseline(a, b)
	if !n.Noisy {
		t.Fatal("status-flapping baseline should be noisy")
	}
}

func TestEvaluateBaselineVolatileBody(t *testing.T) {
	// Same structure but volatile tokens should normalize to same structural hash.
	a := FingerprintResponse(200, []byte(`{"msg":"hi","nonce":"aaaaaaaaaaaaaaaa","n":1}`))
	b := FingerprintResponse(200, []byte(`{"msg":"hi","nonce":"bbbbbbbbbbbbbbbb","n":2}`))
	n := EvaluateBaseline(a, b)
	if n.Noisy {
		t.Fatalf("normalized volatile body should not be noisy: %s", n.Reason)
	}
}

func TestEvaluateBaselineRandomizedNoise(t *testing.T) {
	// Completely different high-entropy bodies => noisy.
	a := FingerprintResponse(200, []byte("AZq9!mK2@pL8#xR4$vT6%yN1&bW3*cJ7^dH5(fG0)"))
	b := FingerprintResponse(200, []byte("QwErTyUiOpAsDfGhJkLzXcVbNm1234567890!@#$%^"))
	n := EvaluateBaseline(a, b)
	if !n.Noisy {
		t.Fatal("randomized high-entropy baseline should be noisy")
	}
}

func TestStructuralDistance(t *testing.T) {
	a := FingerprintResponse(200, []byte("same"))
	b := FingerprintResponse(200, []byte("same"))
	if d := StructuralDistance(a, b); d != 0 {
		t.Fatalf("distance=%v want 0", d)
	}
	c := FingerprintResponse(200, []byte("completely different payload shape and size"))
	if d := StructuralDistance(a, c); d < 0.35 {
		t.Fatalf("expected material distance, got %v", d)
	}
}
