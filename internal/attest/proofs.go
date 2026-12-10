package attest

import "math/bits"

// proofs.go - the Merkle proof sweep: every leaf's audit path is checked
// against the claimed root in one pass, with the spread of sampled indices.

// -----------------------------------------------------------------------------
// Proof sweep
// -----------------------------------------------------------------------------

// verifyAllProofs checks every leaf's audit path against root in one sweep. It
// returns the first failing leaf index (-1 if none), the number of failures and
// the number of leaves examined.
//
// It reuses the level-folding of the tree and combines each leaf's accumulated
// hash with its sibling at every level, so the whole set of proofs costs
// O(n log n) hashes instead of O(n^2).
func verifyAllProofs(root []byte, leaves [][]byte) (int, int, int) {
	n := len(leaves)
	if n == 0 {
		return -1, 0, 0
	}
	h := newHasher()
	cur := make([][hashSize]byte, n)
	acc := make([][hashSize]byte, n)
	pos := make([]int, n)
	for i, leaf := range leaves {
		cur[i] = h.leaf(i, leaf)
		acc[i] = cur[i]
		pos[i] = i
	}
	for len(cur) > 1 {
		next := make([][hashSize]byte, (len(cur)+1)/2)
		for j := range next {
			left := &cur[2*j]
			right := left
			if 2*j+1 < len(cur) {
				right = &cur[2*j+1]
			}
			next[j] = h.node(left[:], right[:])
		}
		for i := 0; i < n; i++ {
			sib := pos[i] ^ 1
			if sib >= len(cur) {
				sib = len(cur) - 1
			}
			s := cur[sib]
			if pos[i]&1 == 0 {
				acc[i] = h.node(acc[i][:], s[:])
			} else {
				acc[i] = h.node(s[:], acc[i][:])
			}
			pos[i] >>= 1
		}
		cur = next
	}
	first := -1
	fails := 0
	for i := 0; i < n; i++ {
		if !equalBytes(acc[i][:], root) {
			fails++
			if first < 0 {
				first = i
			}
		}
	}
	return first, fails, n
}

// spreadIndices returns up to width distinct leaf indices spread across n,
// always including the first and last leaves. It is deterministic so two
// verifiers check the same proofs.
func spreadIndices(n, width int) []int {
	if n <= 0 {
		return nil
	}
	if width >= n {
		out := make([]int, n)
		for i := range out {
			out[i] = i
		}
		return out
	}
	if width <= 1 {
		return []int{0}
	}
	out := make([]int, 0, width)
	for i := 0; i < width; i++ {
		idx := i * n / width
		if idx >= n {
			idx = n - 1
		}
		if len(out) > 0 && out[len(out)-1] == idx {
			continue
		}
		out = append(out, idx)
	}
	if out[len(out)-1] != n-1 {
		out = append(out, n-1)
	}
	return out
}

// ceilLog2 returns the smallest k with 2^k >= n, for n >= 1.
func ceilLog2(n int) int {
	if n <= 1 {
		return 0
	}
	return bits.Len(uint(n - 1))
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// shortHex abbreviates a hex string for one-line messages.
func shortHex(s string) string {
	if len(s) <= 16 {
		return s
	}
	return s[:8] + "…" + s[len(s)-8:]
}
