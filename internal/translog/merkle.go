// Package translog implements an append-only transparency log for Sift
// evidence, following the Merkle tree construction of RFC 6962 (Certificate
// Transparency) with Ed25519-signed tree heads.
//
// A transparency log answers a question a plain hash chain cannot: "has this
// log ever rewritten its history?" A signed tree head commits to the whole log
// at a size; an inclusion proof shows one entry is in it; a consistency proof
// shows that a later tree head is an append-only extension of an earlier one.
// Together they let a third party detect a log that quietly dropped or reordered
// entries, without trusting the operator.
package translog

import (
	"errors"

	"github.com/asadbekabdulboqiyev/sift/internal/trustkernel"
)

// HashSize is the size in bytes of a leaf or node hash (SHA-256).
const HashSize = trustkernel.HashSize

// Hash is one 32-byte Merkle hash. It aliases trustkernel.Hash so values
// are interchangeable with the shared primitives (consolidated
// 2026-12-08, audit W7); the RFC6962 vector tests pin the bytes.
type Hash = trustkernel.Hash

// ErrBadIndex is returned when a leaf index is outside the tree.
var ErrBadIndex = errors.New("translog: leaf index outside the tree")

// ErrBadSize is returned when a tree size is negative or exceeds the log.
var ErrBadSize = errors.New("translog: tree size outside the log")

// EmptyRoot returns the RFC 6962 empty-tree hash, SHA-256 of the empty string.
func EmptyRoot() Hash { return trustkernel.EmptyRoot() }

// LeafHash returns SHA-256(0x00 || data), the RFC 6962 leaf hash.
func LeafHash(data []byte) Hash { return trustkernel.LeafHash(data) }

// nodeHash returns SHA-256(0x01 || left || right), the RFC 6962 node hash.
func nodeHash(left, right Hash) Hash { return trustkernel.NodeHash(left, right) }

// largestPow2LessThan returns the largest power of two strictly less than n,
// for n > 1.
func largestPow2LessThan(n int) int { return trustkernel.LargestPow2LessThan(n) }

// root computes the Merkle Tree Hash of leafHashes per RFC 6962.
func root(leafHashes []Hash) Hash { return trustkernel.MerkleRoot(leafHashes) }

// inclusionPath returns the audit path proving leaf m is in a tree of size n,
// per RFC 6962 PATH.
func inclusionPath(m, n int, leafHashes []Hash) []Hash {
	if n == 1 {
		return nil
	}
	k := largestPow2LessThan(n)
	if m < k {
		return append(inclusionPath(m, k, leafHashes[:k]), root(leafHashes[k:n]))
	}
	return append(inclusionPath(m-k, n-k, leafHashes[k:]), root(leafHashes[:k]))
}

// VerifyInclusion checks that leafHash at index index is included in a tree of
// the given size whose root is rootHash, using the RFC 6962 audit path.
func VerifyInclusion(index, size int, leafHash Hash, proof []Hash, rootHash Hash) bool {
	if index < 0 || size <= 0 || index >= size {
		return false
	}
	fn, sn := index, size-1
	r := leafHash
	for _, p := range proof {
		if fn%2 == 1 || fn == sn {
			r = nodeHash(p, r)
			for fn%2 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			r = nodeHash(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && r == rootHash
}

// consistencySubproof is the RFC 6962 SUBPROOF(m, D[n], b).
func consistencySubproof(m, n int, leafHashes []Hash, complete bool) []Hash {
	if m == n {
		if complete {
			return nil
		}
		return []Hash{root(leafHashes[:m])}
	}
	k := largestPow2LessThan(n)
	if m <= k {
		return append(consistencySubproof(m, k, leafHashes[:k], complete), root(leafHashes[k:n]))
	}
	return append(consistencySubproof(m-k, n-k, leafHashes[k:], false), root(leafHashes[:k]))
}

// consistencyPath returns the proof that the tree of size m is a prefix of the
// tree of size n, per RFC 6962 PROOF.
func consistencyPath(m, n int, leafHashes []Hash) []Hash {
	if m == 0 || m == n {
		return nil
	}
	return consistencySubproof(m, n, leafHashes, true)
}

// VerifyConsistency checks that firstRoot (tree of size firstSize) is a prefix
// of secondRoot (tree of size secondSize), using the RFC 6962 consistency proof.
func VerifyConsistency(firstSize, secondSize int, firstRoot, secondRoot Hash, proof []Hash) bool {
	if firstSize < 0 || secondSize < 0 || firstSize > secondSize {
		return false
	}
	// The empty tree is trivially a prefix of anything; an empty proof is the
	// whole claim and nothing binds secondRoot.
	if firstSize == 0 {
		return len(proof) == 0
	}
	old, newRoot, rest, ok := verifyConsistency(firstSize, secondSize, true, firstRoot, proof)
	return ok && len(rest) == 0 && old == firstRoot && newRoot == secondRoot
}

// verifyConsistency mirrors RFC 6962's SUBPROOF structure as a verifier.
//
// complete reports whether the caller already holds the old subtree root
// (knownOld); when it does not, the old root is the first proof element. It
// returns the reconstructed old and new subtree roots plus the unconsumed
// remainder, so a proof with extra elements is rejected rather than ignored.
func verifyConsistency(m, n int, complete bool, knownOld Hash, proof []Hash) (old, newRoot Hash, rest []Hash, ok bool) {
	if m == n {
		if complete {
			return knownOld, knownOld, proof, true
		}
		if len(proof) == 0 {
			return Hash{}, Hash{}, nil, false
		}
		return proof[0], proof[0], proof[1:], true
	}
	k := largestPow2LessThan(n)
	if m <= k {
		// proof = <consistency of m within left k> : <right subtree root>
		if len(proof) == 0 {
			return Hash{}, Hash{}, nil, false
		}
		rightRoot := proof[len(proof)-1]
		old, leftNew, rest, ok := verifyConsistency(m, k, complete, knownOld, proof[:len(proof)-1])
		if !ok {
			return Hash{}, Hash{}, nil, false
		}
		return old, nodeHash(leftNew, rightRoot), rest, true
	}
	// m > k: proof = <consistency of the right part> : <left subtree root>
	if len(proof) == 0 {
		return Hash{}, Hash{}, nil, false
	}
	leftRoot := proof[len(proof)-1]
	oldRight, newRight, rest, ok := verifyConsistency(m-k, n-k, false, Hash{}, proof[:len(proof)-1])
	if !ok {
		return Hash{}, Hash{}, nil, false
	}
	return nodeHash(leftRoot, oldRight), nodeHash(leftRoot, newRight), rest, true
}
