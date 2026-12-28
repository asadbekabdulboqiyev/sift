package shamir

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"testing"
)

func TestMulAndInv(t *testing.T) {
	// Classic AES field example: 0x57 * 0x83 = 0xc1.
	if got := mul(0x57, 0x83); got != 0xc1 {
		t.Fatalf("mul(0x57,0x83) = %#x, want 0xc1", got)
	}
	for a := 1; a < 256; a++ {
		if got := mul(byte(a), inv(byte(a))); got != 1 {
			t.Fatalf("mul(%d, inv(%d)) = %d", a, a, got)
		}
	}
}

func TestSplitCombineAllSubsets(t *testing.T) {
	secrets := [][]byte{
		{0x01},
		bytes.Repeat([]byte{0xAB}, 2),
		[]byte("break-glass master recovery key 32b"),
		bytes.Repeat([]byte{0x00}, 33),
	}
	for _, secret := range secrets {
		for n := 2; n <= 6; n++ {
			for m := 2; m <= n; m++ {
				shares, err := Split(secret, m, n, rand.Reader)
				if err != nil {
					t.Fatalf("Split(%d bytes, %d-of-%d): %v", len(secret), m, n, err)
				}
				if len(shares) != n {
					t.Fatalf("got %d shares", len(shares))
				}
				for i, sh := range shares {
					if len(sh) != 1+len(secret) || sh[0] != byte(i+1) {
						t.Fatalf("share %d = %x", i, sh)
					}
				}
				// Every m-subset must reconstruct the secret.
				for _, subset := range subsets(shares, m) {
					got, err := Combine(subset)
					if err != nil {
						t.Fatalf("Combine(%d-of-%d): %v", m, n, err)
					}
					if !bytes.Equal(got, secret) {
						t.Fatalf("Combine(%d-of-%d) = %x, want %x", m, n, got, secret)
					}
				}
				// Fewer than m shares must not reveal it.
				if m > 2 && len(secret) > 1 {
					got, err := Combine(shares[:m-1])
					if err != nil {
						t.Fatalf("Combine(short): %v", err)
					}
					if bytes.Equal(got, secret) {
						t.Fatalf("%d-of-%d shares revealed the secret", m-1, n)
					}
				}
			}
		}
	}
}

func subsets(shares [][]byte, m int) [][][]byte {
	var out [][][]byte
	var walk func(start int, cur [][]byte)
	walk = func(start int, cur [][]byte) {
		if len(cur) == m {
			out = append(out, append([][]byte(nil), cur...))
			return
		}
		for i := start; i < len(shares); i++ {
			walk(i+1, append(cur, shares[i]))
		}
	}
	walk(0, nil)
	return out
}

func TestCombineRejectsBadShareSets(t *testing.T) {
	shares, err := Split([]byte("secret"), 2, 3, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][][]byte{
		"none":           nil,
		"one":            shares[:1],
		"duplicate x":    {shares[0], shares[0]},
		"mismatched len": {shares[0], {shares[1][0]}},
		"x zero":         {{0, 1}, {1, 2}},
		"empty share":    {{}, shares[1]},
		"short share":    {{1}, shares[1]},
	}
	for name, set := range cases {
		if _, err := Combine(set); !errors.Is(err, ErrShares) {
			t.Errorf("%s: err = %v, want ErrShares", name, err)
		}
	}

	// A corrupted share changes the result (never silently returns the secret).
	corrupt := append([][]byte(nil), shares...)
	corrupt[0] = append([]byte(nil), shares[0]...)
	corrupt[0][1] ^= 0xFF
	got, err := Combine(corrupt)
	if err != nil {
		t.Fatalf("Combine(corrupt): %v", err)
	}
	if bytes.Equal(got, []byte("secret")) {
		t.Fatal("a corrupted share still reconstructed the secret")
	}
}

func TestSplitValidation(t *testing.T) {
	cases := []struct {
		name   string
		secret []byte
		m, n   int
		rnd    io.Reader
	}{
		{"empty secret", nil, 2, 3, rand.Reader},
		{"threshold 1", []byte("s"), 1, 3, rand.Reader},
		{"threshold > shares", []byte("s"), 4, 3, rand.Reader},
		{"too many shares", []byte("s"), 2, 256, rand.Reader},
		{"nil randomness", []byte("s"), 2, 3, nil},
	}
	for _, c := range cases {
		if _, err := Split(c.secret, c.m, c.n, c.rnd); err == nil {
			t.Errorf("%s: no error", c.name)
		}
	}
}

// failingReader proves a randomness failure is surfaced, not silently used.
type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("no entropy") }

func TestSplitSurfacesRandomnessFailure(t *testing.T) {
	if _, err := Split([]byte("s"), 2, 3, failingReader{}); err == nil {
		t.Fatal("no error from a failing randomness source")
	}
}
