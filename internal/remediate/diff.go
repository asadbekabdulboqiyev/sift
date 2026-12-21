package remediate

// diff.go - unified diff generation with a Myers line diff.
//
// The engine only ever diffs two versions of the same file: the original and
// the rewritten one. Myers' O((N+M)D) algorithm fits because D (the number of
// changed lines) is small for a targeted fix, and the output is a standard
// `git apply`-able unified diff.
//
// The trace stores only the k-diagonal band actually visited at each depth
// (2d+1 entries), so memory is O(D^2) rather than O((N+M)^2): a local fix on a
// large file stays cheap, and a pathological rewrite falls back to a coarse
// whole-file replacement instead of exhausting memory.

import (
	"fmt"
	"strings"
)

// diffOp is one line of the edit script: ' ' equal, '-' only in old, '+' only
// in new.
type diffOp struct {
	kind byte
	text string
}

// splitLines splits content into lines without their terminator. A trailing
// newline does not produce a final empty line.
func splitLines(b []byte) []string {
	s := string(b)
	if s == "" {
		return nil
	}
	lines := strings.Split(s, "\n")
	if strings.HasSuffix(s, "\n") {
		lines = lines[:len(lines)-1]
	}
	return lines
}

// maxDiffCost bounds the Myers search. Beyond it the two versions are
// considered wholly different, which is still a correct (if coarse) patch.
const maxDiffCost = 10000

// myers returns the line edit script from a to b.
func myers(a, b []string) []diffOp {
	n, m := len(a), len(b)
	max := n + m
	if max == 0 {
		return nil
	}
	offset := max
	v := make([]int, 2*max+1)
	var trace [][]int
	for d := 0; d <= max && d <= maxDiffCost; d++ {
		// Snapshot the band visited so far (state after d-1 steps).
		band := make([]int, 2*d+1)
		copy(band, v[offset-d:offset+d+1])
		trace = append(trace, band)
		for k := -d; k <= d; k += 2 {
			var x int
			if k == -d || (k != d && v[offset+k-1] < v[offset+k+1]) {
				x = v[offset+k+1]
			} else {
				x = v[offset+k-1] + 1
			}
			y := x - k
			for x < n && y < m && a[x] == b[y] {
				x++
				y++
			}
			v[offset+k] = x
			if x >= n && y >= m {
				return backtrack(trace, a, b, d)
			}
		}
	}
	// Cost guard: everything is a change.
	ops := make([]diffOp, 0, len(a)+len(b))
	for _, line := range a {
		ops = append(ops, diffOp{'-', line})
	}
	for _, line := range b {
		ops = append(ops, diffOp{'+', line})
	}
	return ops
}

func backtrack(trace [][]int, a, b []string, d int) []diffOp {
	x, y := len(a), len(b)
	ops := make([]diffOp, 0, len(a)+len(b))
	for ; d > 0; d-- {
		band := trace[d] // length 2d+1, diagonal k at index k+d
		at := func(k int) int { return band[k+d] }
		k := x - y
		var prevK int
		if k == -d || (k != d && at(k-1) < at(k+1)) {
			prevK = k + 1
		} else {
			prevK = k - 1
		}
		prevX := at(prevK)
		prevY := prevX - prevK
		for x > prevX && y > prevY {
			x--
			y--
			ops = append(ops, diffOp{' ', a[x]})
		}
		if x == prevX {
			y--
			ops = append(ops, diffOp{'+', b[y]})
		} else {
			x--
			ops = append(ops, diffOp{'-', a[x]})
		}
	}
	for x > 0 && y > 0 {
		x--
		y--
		ops = append(ops, diffOp{' ', a[x]})
	}
	for i, j := 0, len(ops)-1; i < j; i, j = i+1, j-1 {
		ops[i], ops[j] = ops[j], ops[i]
	}
	return ops
}

// positionedOp is a diffOp with the 0-based line index it occupies in the old
// and new file before the op is consumed.
type positionedOp struct {
	diffOp
	aPos, bPos int
}

func position(ops []diffOp) []positionedOp {
	out := make([]positionedOp, len(ops))
	var a, b int
	for i, op := range ops {
		out[i] = positionedOp{diffOp: op, aPos: a, bPos: b}
		switch op.kind {
		case ' ':
			a++
			b++
		case '-':
			a++
		case '+':
			b++
		}
	}
	return out
}

// UnifiedDiff renders a standard git-style unified diff for one file.
func UnifiedDiff(path string, old, new []byte, context int) string {
	if string(old) == string(new) {
		return ""
	}
	if context < 0 {
		context = 3
	}
	a, b := splitLines(old), splitLines(new)
	ops := position(myers(a, b))
	oldNL := len(old) > 0 && old[len(old)-1] == '\n'
	newNL := len(new) > 0 && new[len(new)-1] == '\n'

	var sb strings.Builder
	fmt.Fprintf(&sb, "diff --git a/%s b/%s\n--- a/%s\n+++ b/%s\n", path, path, path, path)

	// Indices of changed ops, grouped into [start,end) hunks expanded by the
	// context and merged when they overlap.
	type span struct{ start, end int }
	var spans []span
	for i, op := range ops {
		if op.kind == ' ' {
			continue
		}
		start, end := i-context, i+context+1
		if start < 0 {
			start = 0
		}
		if end > len(ops) {
			end = len(ops)
		}
		if len(spans) > 0 && start <= spans[len(spans)-1].end {
			if end > spans[len(spans)-1].end {
				spans[len(spans)-1].end = end
			}
			continue
		}
		spans = append(spans, span{start, end})
	}

	for _, sp := range spans {
		aStart, bStart := ops[sp.start].aPos, ops[sp.start].bPos
		aCount, bCount := 0, 0
		for _, op := range ops[sp.start:sp.end] {
			if op.kind != '+' {
				aCount++
			}
			if op.kind != '-' {
				bCount++
			}
		}
		hunkA, hunkB := aStart+1, bStart+1
		if aCount == 0 {
			hunkA = aStart
		}
		if bCount == 0 {
			hunkB = bStart
		}
		fmt.Fprintf(&sb, "@@ -%s +%s @@\n", hunkRange(hunkA, aCount), hunkRange(hunkB, bCount))
		for _, op := range ops[sp.start:sp.end] {
			sb.WriteByte(op.kind)
			sb.WriteString(op.text)
			sb.WriteByte('\n')
			// Git's missing-final-newline marker applies to the last line of
			// the source that has no terminator.
			noNL := (op.kind == ' ' || op.kind == '-') && op.aPos == len(a)-1 && !oldNL
			if op.kind == '+' && op.bPos == len(b)-1 && !newNL {
				noNL = true
			}
			if noNL {
				sb.WriteString("\\ No newline at end of file\n")
			}
		}
	}
	return sb.String()
}

func hunkRange(start, count int) string {
	if count == 1 {
		return fmt.Sprintf("%d", start)
	}
	return fmt.Sprintf("%d,%d", start, count)
}
