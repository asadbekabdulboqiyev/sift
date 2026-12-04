package sealqr

import "testing"

func TestEncode(t *testing.T) {
	m, err := Encode(`{"v":1,"id":"ss-cert-1"}`, ECM)
	if err != nil {
		t.Fatal(err)
	}
	if len(m) < 21 {
		t.Fatalf("size=%d", len(m))
	}
	if len(m[0]) != len(m) {
		t.Fatal("not square")
	}
	dark := 0
	for _, r := range m {
		for _, c := range r {
			if c {
				dark++
			}
		}
	}
	if dark == 0 || dark == len(m)*len(m) {
		t.Fatal("degenerate")
	}
}

func TestRSBlockIndexMapping(t *testing.T) {
	cases := []struct {
		ec   ECLevel
		want int
	}{
		{ECL, 0},
		{ECM, 1},
		{ECQ, 2},
		{ECH, 3},
	}
	for _, c := range cases {
		got, err := rsBlockIndex(c.ec)
		if err != nil || got != c.want {
			t.Fatalf("rsBlockIndex(%v)=%d err=%v want=%d", c.ec, got, err, c.want)
		}
	}
}

func TestEncodeLongPayloadNoPanic(t *testing.T) {
	payload := "sift360:cert=f3cc9f8ab65cac237fd6e1a7a8bd556c;evh=0123456789abcdef0123456789abcdef;target=https://example.com/path"
	m, err := Encode(payload, ECM)
	if err != nil {
		t.Fatalf("Encode long payload: %v", err)
	}
	if len(m) == 0 {
		t.Fatal("empty matrix")
	}
}
