package zkp

import (
	"crypto/rand"
	"math/big"
	"testing"
)

func benchRangeProof(b *testing.B) (*RangeProof, Commitment, *big.Int, []byte) {
	b.Helper()
	digest := make([]byte, 32)
	value, bound, blinding := big.NewInt(500), big.NewInt(1000), big.NewInt(42)
	c := Commit(value, blinding)
	proof, err := ProveLessThan(digest, c, bound, value, blinding, rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	return proof, c, bound, digest
}

func BenchmarkProveLessThan(b *testing.B) {
	digest := make([]byte, 32)
	value, bound, blinding := big.NewInt(500), big.NewInt(1000), big.NewInt(42)
	c := Commit(value, blinding)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := ProveLessThan(digest, c, bound, value, blinding, rand.Reader); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyLessThan(b *testing.B) {
	proof, c, bound, digest := benchRangeProof(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := VerifyLessThan(digest, c, bound, proof); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCommit(b *testing.B) {
	value, blinding := big.NewInt(500), big.NewInt(42)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Commit(value, blinding)
	}
}
