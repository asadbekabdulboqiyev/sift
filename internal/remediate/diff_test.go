package remediate

import (
	"math/rand"
	"strings"
	"testing"
)

// applyOps rebuilds b from a: the edit script must be exact.
func applyOps(a []string, ops []diffOp) []string {
	var out []string
	ai := 0
	for _, op := range ops {
		switch op.kind {
		case ' ':
			if a[ai] != op.text {
				panic("context mismatch")
			}
			out = append(out, op.text)
			ai++
		case '-':
			if a[ai] != op.text {
				panic("delete mismatch")
			}
			ai++
		case '+':
			out = append(out, op.text)
		}
	}
	if ai != len(a) {
		panic("old lines left over")
	}
	return out
}

func TestMyersRoundTrip(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	words := []string{"a", "b", "c", "d", "{", "}", "return", "x := 1", ""}
	gen := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = words[rng.Intn(len(words))]
		}
		return out
	}
	for i := 0; i < 300; i++ {
		a, b := gen(rng.Intn(25)), gen(rng.Intn(25))
		got := applyOps(a, myers(a, b))
		if strings.Join(got, "\x00") != strings.Join(b, "\x00") {
			t.Fatalf("case %d:\na=%q\nb=%q\ngot=%q", i, a, b, got)
		}
	}
}

func TestMyersEdgeCases(t *testing.T) {
	cases := []struct {
		name string
		a, b []string
	}{
		{"both empty", nil, nil},
		{"insert into empty", nil, []string{"x", "y"}},
		{"delete all", []string{"x", "y"}, nil},
		{"identical", []string{"a", "b"}, []string{"a", "b"}},
		{"replace", []string{"a", "b", "c"}, []string{"a", "x", "c"}},
		{"prefix and suffix", []string{"h", "1", "2", "t"}, []string{"h", "1", "z", "2", "t"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := applyOps(tc.a, myers(tc.a, tc.b))
			if strings.Join(got, "\x00") != strings.Join(tc.b, "\x00") {
				t.Fatalf("got %q want %q", got, tc.b)
			}
		})
	}
}

func TestUnifiedDiff(t *testing.T) {
	old := []byte("line1\nline2\nline3\nline4\nline5\n")
	new := []byte("line1\nline2 changed\nline3\nline4\nline5\n")
	got := UnifiedDiff("a.txt", old, new, 3)
	want := "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n" +
		"@@ -1,5 +1,5 @@\n line1\n-line2\n+line2 changed\n line3\n line4\n line5\n"
	if got != want {
		t.Fatalf("diff:\n%s\nwant:\n%s", got, want)
	}
}

func TestUnifiedDiffHunkSplitting(t *testing.T) {
	old := []byte(strings.Repeat("same\n", 20) + "old\n" + strings.Repeat("same\n", 20))
	new := []byte(strings.Repeat("same\n", 20) + "new\n" + strings.Repeat("same\n", 20))
	got := UnifiedDiff("f.go", old, new, 3)
	if strings.Count(got, "@@") != 2 { // one hunk, two @@ markers on its header
		t.Fatalf("want one hunk, got:\n%s", got)
	}
	if !strings.Contains(got, "-old\n+new\n") {
		t.Fatalf("hunk body missing the change:\n%s", got)
	}
	// Two changes 20 lines apart produce two hunks.
	old2 := []byte("a\n" + strings.Repeat("same\n", 20) + "b\n")
	new2 := []byte("A\n" + strings.Repeat("same\n", 20) + "B\n")
	if n := strings.Count(UnifiedDiff("f.go", old2, new2, 3), "@@ -"); n != 2 {
		t.Fatalf("want 2 hunks, got %d:\n%s", n, UnifiedDiff("f.go", old2, new2, 3))
	}
}

func TestUnifiedDiffNoFinalNewline(t *testing.T) {
	got := UnifiedDiff("f.txt", []byte("a\nb"), []byte("a\nc"), 3)
	if !strings.Contains(got, "\\ No newline at end of file") {
		t.Fatalf("missing the no-newline marker:\n%s", got)
	}
	// The marker must follow both the removed and the added last line.
	if strings.Count(got, "\\ No newline at end of file") != 2 {
		t.Fatalf("want a marker for old and new:\n%s", got)
	}
}

func TestUnifiedDiffEmpty(t *testing.T) {
	if got := UnifiedDiff("f.txt", []byte("same\n"), []byte("same\n"), 3); got != "" {
		t.Fatalf("identical content produced a diff: %q", got)
	}
	got := UnifiedDiff("new.txt", nil, []byte("one\ntwo\n"), 3)
	if !strings.Contains(got, "@@ -0,0 +1,2 @@") {
		t.Fatalf("insertion into an empty file:\n%s", got)
	}
	got = UnifiedDiff("gone.txt", []byte("one\ntwo\n"), nil, 3)
	if !strings.Contains(got, "@@ -1,2 +0,0 @@") {
		t.Fatalf("deletion of every line:\n%s", got)
	}
}
