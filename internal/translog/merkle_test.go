package translog

import (
	"bytes"
	"crypto/sha256"
	"testing"
)

func hashes(data ...string) []Hash {
	out := make([]Hash, len(data))
	for i, d := range data {
		out[i] = LeafHash([]byte(d))
	}
	return out
}

func TestRootEmptyAndSingle(t *testing.T) {
	if got := root(nil); got != EmptyRoot() {
		t.Fatalf("empty root mismatch")
	}
	if want := sha256.Sum256(nil); EmptyRoot() != Hash(want) {
		t.Fatalf("EmptyRoot is not SHA-256(\"\")")
	}
	l := hashes("a")
	if root(l) != l[0] {
		t.Fatalf("single-leaf root must be the leaf hash")
	}
}

func TestRootTwoLeaves(t *testing.T) {
	l := hashes("a", "b")
	if got, want := root(l), nodeHash(l[0], l[1]); got != want {
		t.Fatalf("two-leaf root mismatch")
	}
}

// TestTreeShapeIsUnambiguous pins that [a,b,c] and [a,b,c,c] hash differently.
func TestTreeShapeIsUnambiguous(t *testing.T) {
	if root(hashes("a", "b", "c")) == root(hashes("a", "b", "c", "c")) {
		t.Fatal("3-leaf and 4-leaf trees collided")
	}
}

func TestInclusionProofsVerify(t *testing.T) {
	leaves := hashes("a", "b", "c", "d", "e", "f", "g", "h", "i")
	for n := 1; n <= len(leaves); n++ {
		r := root(leaves[:n])
		for m := 0; m < n; m++ {
			proof := inclusionPath(m, n, leaves[:n])
			if !VerifyInclusion(m, n, leaves[m], proof, r) {
				t.Fatalf("valid inclusion proof rejected at n=%d m=%d", n, m)
			}
			// Wrong index must fail.
			if m+1 < n && VerifyInclusion(m+1, n, leaves[m], proof, r) {
				t.Fatalf("inclusion accepted for wrong index n=%d m=%d", n, m)
			}
			// Tampered root must fail.
			bad := r
			bad[0] ^= 0xff
			if VerifyInclusion(m, n, leaves[m], proof, bad) {
				t.Fatalf("inclusion accepted a tampered root n=%d m=%d", n, m)
			}
			// Tampered path must fail.
			if len(proof) > 0 {
				p2 := append([]Hash(nil), proof...)
				p2[0][0] ^= 0xff
				if VerifyInclusion(m, n, leaves[m], p2, r) {
					t.Fatalf("inclusion accepted a tampered path n=%d m=%d", n, m)
				}
			}
		}
	}
}

func TestConsistencyProofsVerify(t *testing.T) {
	leaves := hashes("a", "b", "c", "d", "e", "f", "g", "h", "i")
	for n := 1; n <= len(leaves); n++ {
		nr := root(leaves[:n])
		for m := 0; m <= n; m++ {
			mr := root(leaves[:m])
			proof := consistencyPath(m, n, leaves[:n])
			if !VerifyConsistency(m, n, mr, nr, proof) {
				t.Fatalf("valid consistency proof rejected m=%d n=%d (len=%d)", m, n, len(proof))
			}
			if m == n {
				continue
			}
			// Tampered second root must fail (for m == 0 the empty proof
			// binds nothing, so the check is skipped).
			if m > 0 {
				bad := nr
				bad[0] ^= 0xff
				if VerifyConsistency(m, n, mr, bad, proof) {
					t.Fatalf("consistency accepted a tampered new root m=%d n=%d", m, n)
				}
			}
			// Tampered first root must fail (unless m == 0, whose root is not bound).
			if m > 0 {
				bad1 := mr
				bad1[0] ^= 0xff
				if VerifyConsistency(m, n, bad1, nr, proof) {
					t.Fatalf("consistency accepted a tampered old root m=%d n=%d", m, n)
				}
			}
			// Tampered proof must fail.
			if len(proof) > 0 {
				p2 := append([]Hash(nil), proof...)
				p2[len(p2)-1][0] ^= 0xff
				if VerifyConsistency(m, n, mr, nr, p2) {
					t.Fatalf("consistency accepted a tampered proof m=%d n=%d", m, n)
				}
			}
		}
	}
}

func TestLargestPow2(t *testing.T) {
	cases := map[int]int{2: 1, 3: 2, 4: 2, 5: 4, 8: 4, 9: 8, 16: 8, 17: 16}
	for n, want := range cases {
		if got := largestPow2LessThan(n); got != want {
			t.Errorf("largestPow2LessThan(%d) = %d, want %d", n, got, want)
		}
	}
}

func TestLeafHashDomainSeparation(t *testing.T) {
	// A leaf hash must never equal a node hash of the same bytes.
	leaf := LeafHash([]byte("x"))
	nh := nodeHash(leaf, leaf)
	if bytes.Equal(leaf[:], nh[:]) {
		t.Fatal("leaf and node hashes collide")
	}
}
