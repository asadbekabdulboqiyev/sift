package logicfuzz

import (
	"math"
	"strconv"
	"testing"
)

func TestBoundaryAmountsAreDeterministicAndOrdered(t *testing.T) {
	a := BoundaryAmounts()
	b := BoundaryAmounts()
	if len(a) != len(b) {
		t.Fatal("boundary list is not stable")
	}
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("position %d differs: %q vs %q", i, a[i], b[i])
		}
	}
	want := map[string]bool{"-100.00": true, "0.00": true, "0.0001": true, "0.005": true,
		strconv.FormatInt(1<<53, 10): true, strconv.FormatInt(math.MaxInt64, 10): true, "9223372036854775808": true}
	for _, v := range a {
		if !want[v] {
			t.Errorf("unexpected boundary %q", v)
		}
		delete(want, v)
	}
	if len(want) != 0 {
		t.Errorf("missing boundaries: %v", want)
	}
	// The overflow edge must be exactly MaxInt64+1, which wraps negative.
	if n, err := strconv.ParseInt(a[6], 10, 64); err == nil {
		t.Fatalf("MaxInt64+1 parsed as %d; it must overflow", n)
	}
}

func TestCrossAccountCasesAlwaysDiffer(t *testing.T) {
	cases := CrossAccountCases("acct-1", "UZS")
	if len(cases) != 3 {
		t.Fatalf("cases = %d, want 3", len(cases))
	}
	seen := map[string]bool{}
	for _, c := range cases {
		if c.SessionValue == c.RequestValue {
			t.Errorf("%s: request value equals the session value (%q)", c.Field, c.SessionValue)
		}
		if c.Why == "" {
			t.Errorf("%s: no reason", c.Field)
		}
		if seen[c.Field] {
			t.Errorf("duplicate field %s", c.Field)
		}
		seen[c.Field] = true
	}
	if got := CrossAccountCases("acct-1", "USD")[2].RequestValue; got != "UZS" {
		t.Fatalf("USD flips to %q, want UZS", got)
	}
	if got := CrossAccountCases("acct-1", "")[2].RequestValue; got != "XXX" {
		t.Fatalf("empty currency flips to %q, want XXX", got)
	}
}

func TestReplaysAndNonces(t *testing.T) {
	replays := IdempotencyReplays("key-1", 8)
	if len(replays) != 8 {
		t.Fatalf("replays = %d", len(replays))
	}
	for _, k := range replays {
		if k != "key-1" {
			t.Fatalf("replay key = %q", k)
		}
	}
	if got := IdempotencyReplays("k", -3); len(got) != 0 {
		t.Fatalf("negative count = %v", got)
	}
	nonces := FreshNonces("n", 5)
	uniq := map[string]bool{}
	for _, n := range nonces {
		if uniq[n] {
			t.Fatalf("duplicate control nonce %q", n)
		}
		uniq[n] = true
	}
	if len(FreshNonces("n", -1)) != 0 {
		t.Fatal("negative nonce count")
	}
}
