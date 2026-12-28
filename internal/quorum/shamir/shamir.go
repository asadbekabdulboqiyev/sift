// Package shamir implements Shamir's Secret Sharing over GF(256) for
// break-glass recovery: a master recovery key is split into N shares held by
// officers or smartcards, and any M of them reconstruct it. Fewer than M
// shares carry no information about the secret.
//
// The field is GF(2^8) with the AES reduction polynomial x^8+x^4+x^3+x+1
// (0x11b). A share is encoded as [x, y...]: one nonzero evaluation point
// followed by one y byte per secret byte. Splitting reads randomness from the
// caller-supplied io.Reader (crypto/rand.Reader in production, a fixed reader
// in tests).
package shamir

import (
	"errors"
	"fmt"
	"io"
)

// MaxShares is the number of nonzero x coordinates in GF(256).
const MaxShares = 255

// Sentinel errors.
var (
	ErrThreshold = errors.New("shamir: threshold must be between 2 and the share count")
	ErrShares    = errors.New("shamir: invalid share set")
	ErrSecret    = errors.New("shamir: empty secret")
)

// mul multiplies two field elements with the AES polynomial (Russian peasant
// multiplication, constant-time in the operand values).
func mul(a, b byte) byte {
	var p byte
	for i := 0; i < 8; i++ {
		if b&1 != 0 {
			p ^= a
		}
		hi := a & 0x80
		a <<= 1
		if hi != 0 {
			a ^= 0x1b
		}
		b >>= 1
	}
	return p
}

// inv returns the multiplicative inverse a^254 (a != 0).
func inv(a byte) byte {
	if a == 0 {
		return 0 // callers never divide by zero: x coordinates are distinct
	}
	p := byte(1)
	for i := 0; i < 254; i++ {
		p = mul(p, a)
	}
	return p
}

func div(a, b byte) byte { return mul(a, inv(b)) }

// eval evaluates the polynomial with the given coefficients (a[0] is the
// constant term, the secret byte) at x.
func eval(coeffs []byte, x byte) byte {
	y := coeffs[len(coeffs)-1]
	for i := len(coeffs) - 2; i >= 0; i-- {
		y = mul(y, x) ^ coeffs[i]
	}
	return y
}

// wipe zeroes b.
func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// Split splits secret into n shares, any m of which reconstruct it. Each
// share is 1+len(secret) bytes. m must be at least 2 (a 1-of-N split is just
// copies of the secret) and at most n, and n at most 255.
func Split(secret []byte, m, n int, rnd io.Reader) ([][]byte, error) {
	if len(secret) == 0 {
		return nil, ErrSecret
	}
	if m < 2 || n < m || n > MaxShares {
		return nil, fmt.Errorf("%w (m=%d, n=%d)", ErrThreshold, m, n)
	}
	if rnd == nil {
		return nil, errors.New("shamir: nil randomness source")
	}
	shares := make([][]byte, n)
	for i := range shares {
		shares[i] = make([]byte, 1+len(secret))
		shares[i][0] = byte(i + 1) // x = 1..n, never 0
	}
	coeffs := make([]byte, m)
	defer wipe(coeffs)
	for j := range secret {
		coeffs[0] = secret[j]
		if _, err := io.ReadFull(rnd, coeffs[1:]); err != nil {
			return nil, fmt.Errorf("shamir: randomness: %w", err)
		}
		for i := 0; i < n; i++ {
			shares[i][1+j] = eval(coeffs, byte(i+1))
		}
	}
	return shares, nil
}

// Combine reconstructs the secret from shares by Lagrange interpolation at
// x=0. It does not know the threshold: fewer than m shares produce a wrong
// (information-theoretically indistinguishable) secret, so callers that need
// confirmation must verify the recovered key against a known public key.
func Combine(shares [][]byte) ([]byte, error) {
	if len(shares) < 2 {
		return nil, fmt.Errorf("%w: need at least 2 shares, got %d", ErrShares, len(shares))
	}
	size := len(shares[0])
	if size < 2 {
		return nil, fmt.Errorf("%w: share is %d bytes, need x plus at least one y", ErrShares, size)
	}
	xs := make([]byte, len(shares))
	seen := map[byte]bool{}
	for i, sh := range shares {
		if len(sh) != size {
			return nil, fmt.Errorf("%w: share %d has %d bytes, share 0 has %d", ErrShares, i, len(sh), size)
		}
		x := sh[0]
		if x == 0 {
			return nil, fmt.Errorf("%w: share %d has x=0", ErrShares, i)
		}
		if seen[x] {
			return nil, fmt.Errorf("%w: duplicate x coordinate %d", ErrShares, x)
		}
		seen[x] = true
		xs[i] = x
	}

	out := make([]byte, size-1)
	for j := 1; j < size; j++ {
		var acc byte
		for i := range shares {
			// Lagrange basis at x=0: product over k != i of x_k/(x_k - x_i).
			num, den := byte(1), byte(1)
			for k := range shares {
				if k == i {
					continue
				}
				num = mul(num, xs[k])
				den = mul(den, xs[k]^xs[i])
			}
			acc ^= mul(shares[i][j], div(num, den))
		}
		out[j-1] = acc
	}
	return out, nil
}
