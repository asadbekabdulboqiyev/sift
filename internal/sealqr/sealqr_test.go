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
