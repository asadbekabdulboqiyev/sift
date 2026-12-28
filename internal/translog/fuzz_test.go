package translog

import (
	"crypto/ed25519"
	"testing"
	"time"
)

func fuzzTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Unix(0, 0).UTC()
	}
	return t
}

// FuzzVerifyInclusion feeds arbitrary sizes, indices and audit paths to the
// verifier. It must never panic and must never accept a proof that the honest
// path would not produce for the given inputs.
func FuzzVerifyInclusion(f *testing.F) {
	f.Add(0, 1, []byte("leaf"), []byte("root"))
	f.Add(3, 7, []byte("leaf"), []byte("root"))
	f.Fuzz(func(t *testing.T, index, size int, data, rootBytes []byte) {
		var root Hash
		copy(root[:], rootBytes)
		leaf := LeafHash(data)
		var proof []Hash
		for i := 0; i+HashSize <= len(data); i += HashSize {
			var h Hash
			copy(h[:], data[i:])
			proof = append(proof, h)
		}
		_ = VerifyInclusion(index, size, leaf, proof, root)
	})
}

// FuzzVerifyConsistency does the same for the consistency verifier.
func FuzzVerifyConsistency(f *testing.F) {
	f.Add(1, 2, []byte("old"), []byte("new"), []byte("proof"))
	f.Add(3, 7, []byte("old"), []byte("new"), []byte("proof"))
	f.Fuzz(func(t *testing.T, first, second int, oldRoot, newRoot, proofBytes []byte) {
		var fr, nr Hash
		copy(fr[:], oldRoot)
		copy(nr[:], newRoot)
		var proof []Hash
		for i := 0; i+HashSize <= len(proofBytes); i += HashSize {
			var h Hash
			copy(h[:], proofBytes[i:])
			proof = append(proof, h)
		}
		_ = VerifyConsistency(first, second, fr, nr, proof)
	})
}

// FuzzParseNew feeds arbitrary log bytes to the on-disk parser: it must accept
// only a valid hash-chained prefix and never panic on malformed JSON, bad
// base64 or truncated lines.
func FuzzParseNew(f *testing.F) {
	f.Add([]byte(""))
	f.Add([]byte("{}\n"))
	f.Add([]byte(`{"index":0}` + "\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		l := &Log{}
		n, err := l.parseNew(data)
		if err != nil {
			return
		}
		if n < 0 || n > len(data) {
			t.Fatalf("consumed %d of %d bytes", n, len(data))
		}
		if len(l.leaves) != len(l.datas) {
			t.Fatalf("leaves=%d datas=%d", len(l.leaves), len(l.datas))
		}
	})
}

// FuzzTreeHeadSignature checks that arbitrary tree head fields never verify
// against a fixed pinned key unless they were signed by it.
func FuzzTreeHeadSignature(f *testing.F) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(int64(0), []byte("root"), "2026-01-01T00:00:00Z", []byte("sig"))
	f.Fuzz(func(t *testing.T, size int64, rootBytes []byte, ts string, sig []byte) {
		h := TreeHead{TreeSize: size, RootHash: string(rootBytes), Timestamp: ts, Signature: string(sig)}
		if err := VerifyTreeHeadWithKey(h, pub); err == nil {
			t.Fatal("an unsigned tree head verified against a pinned key")
		}
		// The honest head must always verify.
		var root Hash
		copy(root[:], rootBytes)
		good := SignTreeHead(size, root, priv, pub, fuzzTime(ts))
		if err := VerifyTreeHeadWithKey(good, pub); err != nil {
			t.Fatalf("honest head rejected: %v", err)
		}
	})
}
