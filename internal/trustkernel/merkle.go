package trustkernel

// merkle.go — RFC 6962 Merkle tree hash primitives.
//
//	LeafHash(data)  = SHA-256(0x00 || data)
//	NodeHash(L, R)  = SHA-256(0x01 || L || R)
//	MerkleRoot({})  = SHA-256("")
//	MerkleRoot({d}) = LeafHash(d)
//	MerkleRoot(D[n]) = NodeHash(MTH(D[0:k]), MTH(D[k:n])),
//	                   k = largest power of two < n
//
// These are the exact constructions pinned by the independent
// python-hashlib vectors in internal/translog/rfc6962_vectors_test.go.

import (
	"crypto/sha256"
	"math/bits"
)

// HashSize is the size in bytes of a leaf or node hash (SHA-256).
const HashSize = sha256.Size

// Hash is one 32-byte Merkle hash. Domain packages alias this type
// (e.g. translog.Hash) so values stay interchangeable.
type Hash [HashSize]byte

// EmptyRoot returns the RFC 6962 empty-tree hash, SHA-256 of the empty string.
func EmptyRoot() Hash { return sha256.Sum256(nil) }

// LeafHash returns SHA-256(0x00 || data), the RFC 6962 leaf hash.
func LeafHash(data []byte) Hash {
	h := sha256.New()
	h.Write([]byte{0})
	h.Write(data)
	var out Hash
	copy(out[:], h.Sum(nil))
	return out
}

// NodeHash returns SHA-256(0x01 || left || right), the RFC 6962 node hash.
func NodeHash(left, right Hash) Hash {
	h := sha256.New()
	h.Write([]byte{1})
	h.Write(left[:])
	h.Write(right[:])
	var out Hash
	copy(out[:], h.Sum(nil))
	return out
}

// LargestPow2LessThan returns the largest power of two strictly less than n,
// for n > 1.
func LargestPow2LessThan(n int) int {
	return 1 << (bits.Len(uint(n-1)) - 1)
}

// MerkleRoot computes the Merkle Tree Hash of leafHashes per RFC 6962.
func MerkleRoot(leafHashes []Hash) Hash {
	n := len(leafHashes)
	switch n {
	case 0:
		return EmptyRoot()
	case 1:
		return leafHashes[0]
	}
	k := LargestPow2LessThan(n)
	return NodeHash(MerkleRoot(leafHashes[:k]), MerkleRoot(leafHashes[k:]))
}
