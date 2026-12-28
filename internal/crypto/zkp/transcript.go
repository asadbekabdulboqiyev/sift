package zkp

import (
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"io"
	"math/big"
)

const fsLabel = "sift-zkp/v1"

// writeLenPrefixed writes an 8-byte big-endian length followed by the bytes,
// preventing ambiguity between concatenated variable-length fields.
func writeLenPrefixed(w io.Writer, b []byte) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(len(b)))
	_, _ = w.Write(buf[:])
	_, _ = w.Write(b)
}

// transcript accumulates the Fiat-Shamir public transcript. Every challenge is
// bound to a fixed protocol label, the document digest, the statement context
// (all public claim values), and all public commitments / first messages.
type transcript struct {
	h hash.Hash
}

func newTranscript(label string, docDigest, ctx []byte, pub ...[]byte) *transcript {
	t := &transcript{h: sha256.New()}
	writeLenPrefixed(t.h, []byte(fsLabel+"/"+label))
	writeLenPrefixed(t.h, docDigest)
	writeLenPrefixed(t.h, ctx)
	for _, item := range pub {
		writeLenPrefixed(t.h, item)
	}
	return t
}

// challenge derives an independent scalar challenge in [0, N) for the given
// tag from a snapshot of the current transcript, without mutating the state.
func (t *transcript) challenge(tag string) *big.Int {
	base := t.h.Sum(nil)
	h := sha256.New()
	writeLenPrefixed(h, base)
	writeLenPrefixed(h, []byte(fsLabel+"/challenge/"+tag))
	return new(big.Int).Mod(new(big.Int).SetBytes(h.Sum(nil)), orderN)
}

// randomScalar samples a uniform scalar in [0, N) by rejection sampling using
// 32-byte big-endian candidates, avoiding modulo bias.
func randomScalar(rnd io.Reader) (*big.Int, error) {
	var buf [32]byte
	for {
		if _, err := io.ReadFull(rnd, buf[:]); err != nil {
			return nil, err
		}
		v := new(big.Int).SetBytes(buf[:])
		if v.Cmp(orderN) < 0 {
			return v, nil
		}
	}
}
