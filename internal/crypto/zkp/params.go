package zkp

import (
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
)

const (
	// hDST is the domain separation tag for the nothing-up-my-sleeve generator H.
	hDST = "sift-zkp/pedersen/H/v1"

	// maxBoundBits caps the bit decomposition cost and keeps the modular
	// range slack (2^k - bound) below 2^252, i.e. negligible compared to N.
	maxBoundBits = 252
)

var (
	curve  = elliptic.P256()
	params = curve.Params()
	orderN = new(big.Int).Set(params.N)
	fieldP = new(big.Int).Set(params.P)
	big3   = big.NewInt(3)

	// ErrInvalidPoint indicates a malformed or off-curve group element.
	ErrInvalidPoint = errors.New("zkp: invalid curve point")
	// ErrInvalidScalar indicates a scalar outside [0, N) or malformed hex.
	ErrInvalidScalar = errors.New("zkp: invalid scalar")
	// ErrInvalidProof indicates a failed proof verification or malformed proof.
	ErrInvalidProof = errors.New("zkp: invalid proof")
	// ErrInvalidInput indicates invalid caller inputs (bounds, values, claims).
	ErrInvalidInput = errors.New("zkp: invalid input")
)

// Point is a NIST P-256 affine point with big.Int coordinates. Its JSON form
// uses lowercase fixed-width hex strings {"x":"<64 hex>","y":"<64 hex>"}.
type Point struct {
	X, Y *big.Int
}

// Commitment is a Pedersen commitment C = value*G + blinding*H, represented as
// a P-256 point. Commitments are homomorphic: Add and Sub operate on the points.
type Commitment = Point

// Params describes the public group parameters, serializable for ss-cert
// artifacts. Validate must be called on any externally supplied Params.
type Params struct {
	Curve string     `json:"curve"`
	G     Commitment `json:"g"`
	H     Commitment `json:"h"`
	N     string     `json:"n"` // order of P-256, hex scalar
	P     string     `json:"p"` // field prime of P-256, hex coordinate
}

// Setup returns the canonical, nothing-up-my-sleeve public parameters.
func Setup() *Params {
	return &Params{
		Curve: "P-256",
		G:     generatorG(),
		H:     generatorH(),
		N:     encodeScalar(orderN),
		P:     encodeCoord(fieldP),
	}
}

// Validate checks that p matches the canonical Setup parameters. In particular
// it rejects a substituted H whose discrete log relative to G might be known,
// which would break the binding property of Pedersen commitments.
func (p *Params) Validate() error {
	if p == nil {
		return fmt.Errorf("%w: nil params", ErrInvalidInput)
	}
	want := Setup()
	if p.Curve != want.Curve || p.N != want.N || p.P != want.P ||
		!pointsEqual(p.G, want.G) || !pointsEqual(p.H, want.H) {
		return fmt.Errorf("%w: params do not match canonical P-256 setup", ErrInvalidInput)
	}
	return nil
}

func generatorG() Point {
	return Point{X: new(big.Int).Set(params.Gx), Y: new(big.Int).Set(params.Gy)}
}

// generatorH derives H by try-and-increment with domain separation tag hDST:
//
//	for counter = 0, 1, 2, ...:
//	    x = SHA-256(hDST || uint32BE(counter)) mod p
//	    y^2 = x^3 - 3x + b mod p
//	    if y^2 is a quadratic residue: y = y^2^((p+1)/4) mod p (p = 3 mod 4)
//	        return (x, y) if on curve and != G
//
// Since hDST is fixed publicly before any secret is chosen, H is a
// nothing-up-my-sleeve value: finding x = log_G(H) requires solving the ECDLP
// for a challenge nobody chose with a trapdoor. Roughly half of candidates have
// a square y^2, so the loop terminates after ~2 iterations with overwhelming
// probability.
func generatorH() Point {
	g := generatorG()
	for counter := uint32(0); ; counter++ {
		h := sha256.New()
		_, _ = h.Write([]byte(hDST))
		var ctr [4]byte
		binary.BigEndian.PutUint32(ctr[:], counter)
		_, _ = h.Write(ctr[:])
		x := new(big.Int).SetBytes(h.Sum(nil))
		x.Mod(x, fieldP)

		y2 := new(big.Int).Mul(x, x) // x^2
		y2.Mul(y2, x)                // x^3
		y2.Sub(y2, new(big.Int).Mul(big3, x))
		y2.Add(y2, params.B)
		y2.Mod(y2, fieldP)

		exp := new(big.Int).Add(fieldP, big.NewInt(1))
		exp.Rsh(exp, 2) // (p+1)/4 since p = 3 mod 4
		y := new(big.Int).Exp(y2, exp, fieldP)
		check := new(big.Int).Mul(y, y)
		check.Mod(check, fieldP)
		if check.Cmp(y2) != 0 {
			continue
		}
		pt := Point{X: x, Y: y}
		if pt.IsValid() && !pointsEqual(pt, g) {
			return pt
		}
	}
}

// IsValid reports whether p is a finite affine point on NIST P-256.
func (p Point) IsValid() bool {
	if p.X == nil || p.Y == nil {
		return false
	}
	if p.X.Sign() < 0 || p.Y.Sign() < 0 || p.X.Cmp(fieldP) >= 0 || p.Y.Cmp(fieldP) >= 0 {
		return false
	}
	return curve.IsOnCurve(p.X, p.Y) //nolint:staticcheck // P-256 point check is the proof's group operation
}

func pointsEqual(a, b Point) bool {
	if !a.IsValid() || !b.IsValid() {
		return false
	}
	return a.X.Cmp(b.X) == 0 && a.Y.Cmp(b.Y) == 0
}

func infinity() Point {
	return Point{X: new(big.Int), Y: new(big.Int)}
}

func isInfinity(p Point) bool {
	return p.X != nil && p.Y != nil && p.X.Sign() == 0 && p.Y.Sign() == 0
}

// Add returns P + Q on P-256. Infinity is represented as (0, 0).
func (p Point) Add(q Point) Point {
	if isInfinity(p) {
		return q
	}
	if isInfinity(q) {
		return p
	}
	x, y := curve.Add(p.X, p.Y, q.X, q.Y) //nolint:staticcheck // P-256 point addition is the proof's group operation
	if x == nil || y == nil {
		return infinity()
	}
	return Point{X: x, Y: y}
}

// Neg returns -P on P-256.
func (p Point) Neg() Point {
	if isInfinity(p) {
		return infinity()
	}
	return Point{X: new(big.Int).Set(p.X), Y: new(big.Int).Sub(fieldP, p.Y)}
}

// Sub returns P - Q on P-256.
func (p Point) Sub(q Point) Point {
	return p.Add(q.Neg())
}

func scalarBaseMul(s *big.Int) Point {
	k := new(big.Int).Mod(s, orderN)
	if k.Sign() == 0 {
		return infinity()
	}
	x, y := curve.ScalarBaseMult(k.Bytes()) //nolint:staticcheck // P-256 scalar multiplication is the proof's group operation
	return Point{X: x, Y: y}
}

func scalarMul(p Point, s *big.Int) Point {
	k := new(big.Int).Mod(s, orderN)
	if k.Sign() == 0 || isInfinity(p) {
		return infinity()
	}
	x, y := curve.ScalarMult(p.X, p.Y, k.Bytes()) //nolint:staticcheck // P-256 scalar multiplication is the proof's group operation
	if x == nil || y == nil {
		return infinity()
	}
	return Point{X: x, Y: y}
}

// Commit computes value*G + blinding*H mod N, with both scalars reduced mod N.
func Commit(value, blinding *big.Int) Commitment {
	if value == nil {
		value = new(big.Int)
	}
	if blinding == nil {
		blinding = new(big.Int)
	}
	return scalarBaseMul(value).Add(scalarMul(generatorH(), blinding))
}

// MarshalJSON encodes the point as {"x":"<hex>","y":"<hex>"}.
func (p Point) MarshalJSON() ([]byte, error) {
	if !p.IsValid() {
		return nil, fmt.Errorf("%w: cannot marshal invalid point", ErrInvalidPoint)
	}
	return []byte(fmt.Sprintf(`{"x":%q,"y":%q}`, encodeCoord(p.X), encodeCoord(p.Y))), nil
}

// UnmarshalJSON strictly decodes a point and rejects off-curve coordinates.
func (p *Point) UnmarshalJSON(data []byte) error {
	var raw struct {
		X string `json:"x"`
		Y string `json:"y"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("%w: malformed point JSON: %v", ErrInvalidPoint, err)
	}
	x, err := decodeHexInt(raw.X, fieldP)
	if err != nil {
		return fmt.Errorf("%w: x coordinate: %v", ErrInvalidPoint, err)
	}
	y, err := decodeHexInt(raw.Y, fieldP)
	if err != nil {
		return fmt.Errorf("%w: y coordinate: %v", ErrInvalidPoint, err)
	}
	pt := Point{X: x, Y: y}
	if !pt.IsValid() {
		return fmt.Errorf("%w: coordinates are not on P-256", ErrInvalidPoint)
	}
	*p = pt
	return nil
}

// encodeScalar returns the canonical 32-byte big-endian lowercase hex form of
// an element of Z_N.
func encodeScalar(v *big.Int) string {
	k := new(big.Int).Mod(v, orderN)
	return hex.EncodeToString(k.FillBytes(make([]byte, 32)))
}

// encodeCoord returns the canonical 32-byte big-endian lowercase hex form of a
// field element of F_P.
func encodeCoord(v *big.Int) string {
	if v == nil {
		v = new(big.Int)
	}
	if v.Sign() < 0 || v.Cmp(fieldP) >= 0 {
		return ""
	}
	return hex.EncodeToString(v.FillBytes(make([]byte, 32)))
}

// decodeHexInt parses an even-length hex string of at most 32 bytes, requiring
// the value to be strictly less than limit. It never panics on malformed input.
func decodeHexInt(s string, limit *big.Int) (*big.Int, error) {
	if len(s) == 0 || len(s)%2 != 0 || len(s) > 64 {
		return nil, ErrInvalidScalar
	}
	raw, err := hex.DecodeString(s)
	if err != nil {
		return nil, ErrInvalidScalar
	}
	v := new(big.Int).SetBytes(raw)
	if v.Cmp(limit) >= 0 {
		return nil, ErrInvalidScalar
	}
	return v, nil
}

func decodeScalar(s string) (*big.Int, error) {
	v, err := decodeHexInt(s, orderN)
	if err != nil {
		return nil, fmt.Errorf("%w: %q", ErrInvalidScalar, s)
	}
	return v, nil
}
