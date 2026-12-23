package pqc

import (
	"crypto/rand"
	"testing"
)

func benchKeySet(b *testing.B) (*PrivateKeySet, *PublicKey) {
	b.Helper()
	priv, err := GenerateKeySet(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(priv.Destroy)
	return priv, priv.Public()
}

func BenchmarkGenerateKeySet(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		priv, err := GenerateKeySet(rand.Reader)
		if err != nil {
			b.Fatal(err)
		}
		priv.Destroy()
	}
}

// BenchmarkSign measures one hybrid signature: Ed25519 + ML-DSA-65 +
// SLH-DSA(SHA2-128s), the slowest of the three by far.
func BenchmarkSign(b *testing.B) {
	priv, _ := benchKeySet(b)
	msg := []byte("sift benchmark message")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Sign(rand.Reader, priv, msg); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkVerify measures the full hybrid verification (all three must
// agree).
func BenchmarkVerify(b *testing.B) {
	priv, pub := benchKeySet(b)
	msg := []byte("sift benchmark message")
	sig, err := Sign(rand.Reader, priv, msg)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := Verify(pub, msg, sig); err != nil {
			b.Fatal(err)
		}
	}
}
