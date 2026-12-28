package zkp

// range.go - a bit-decomposition range proof: 0 <= v < bound for a Pedersen
// commitment C = v*G + r*H.
//
// D = Commit(bound-1, 0) - C commits to d = bound-1-v with blinding -r. The
// prover bit-decomposes d (k = bound.BitLen() bits), commits to every bit,
// proves each committed bit is 0 or 1 with a CDS94 OR-composition of two
// Schnorr proofs, and proves that D - sum(2^i C_i) is w*H for a known w. A
// verifier concludes D commits to a value in [0, 2^k), hence v < bound.
//
// Soundness caveat: the group order is prime, so v is interpreted in [0, N).
// A value v' = v + N would satisfy the range check too; callers bind the
// claim's meaning (error rate, p99 ns, finding count) to a bound far below N.

import (
	"fmt"
	"io"
	"math/big"
)

// BitProof is a CDS94 OR-proof that a Pedersen commitment opens to 0 or 1.
// For branch b the verifier checks s_b*H = A_b + c_b*(C - b*G) and
// c_0 + c_1 = H(transcript).
type BitProof struct {
	A0 Point  `json:"a0"`
	A1 Point  `json:"a1"`
	C0 string `json:"c0"`
	C1 string `json:"c1"`
	S0 string `json:"s0"`
	S1 string `json:"s1"`
}

// RangeProof proves 0 <= v < bound for the committed v.
type RangeProof struct {
	BitLen    int        `json:"bit_len"`
	Bits      []Point    `json:"bits"`
	BitProofs []BitProof `json:"bit_proofs"`
	R         Point      `json:"r"`
	S         string     `json:"s"`
}

func pointBytes(p Point) []byte { return []byte(encodeCoord(p.X) + ":" + encodeCoord(p.Y)) }

// bitContext binds one bit proof to its position and the overall claim.
func bitContext(ctx []byte, i int) []byte {
	return []byte(fmt.Sprintf("%s/bit/%d", string(ctx), i))
}

func proveBitOr(docDigest, ctx []byte, idx int, ci Point, bit uint, r *big.Int, rnd io.Reader) (*BitProof, error) {
	k, err := randomScalar(rnd)
	if err != nil {
		return nil, err
	}
	real := int(bit)
	sim := 1 - real
	A := make([]Point, 2)
	c := make([]*big.Int, 2)
	s := make([]*big.Int, 2)
	A[real] = scalarMul(generatorH(), k)
	if c[sim], err = randomScalar(rnd); err != nil {
		return nil, err
	}
	if s[sim], err = randomScalar(rnd); err != nil {
		return nil, err
	}
	target := ci.Sub(scalarBaseMul(big.NewInt(int64(sim))))
	A[sim] = scalarMul(generatorH(), s[sim]).Sub(scalarMul(target, c[sim]))

	tr := newTranscript("bit-or", docDigest, bitContext(ctx, idx), pointBytes(ci), pointBytes(A[0]), pointBytes(A[1]))
	e := tr.challenge("bit-or")

	c[real] = new(big.Int).Sub(e, c[sim])
	c[real].Mod(c[real], orderN)
	s[real] = new(big.Int).Mul(c[real], r)
	s[real].Add(s[real], k)
	s[real].Mod(s[real], orderN)

	return &BitProof{
		A0: A[0], A1: A[1],
		C0: encodeScalar(c[0]), C1: encodeScalar(c[1]),
		S0: encodeScalar(s[0]), S1: encodeScalar(s[1]),
	}, nil
}

func verifyBitOr(docDigest, ctx []byte, idx int, ci Point, bp *BitProof) error {
	if bp == nil || !ci.IsValid() || !bp.A0.IsValid() || !bp.A1.IsValid() {
		return ErrInvalidProof
	}
	c0, err := decodeScalar(bp.C0)
	if err != nil {
		return ErrInvalidProof
	}
	c1, err := decodeScalar(bp.C1)
	if err != nil {
		return ErrInvalidProof
	}
	s0, err := decodeScalar(bp.S0)
	if err != nil {
		return ErrInvalidProof
	}
	s1, err := decodeScalar(bp.S1)
	if err != nil {
		return ErrInvalidProof
	}
	tr := newTranscript("bit-or", docDigest, bitContext(ctx, idx), pointBytes(ci), pointBytes(bp.A0), pointBytes(bp.A1))
	e := tr.challenge("bit-or")
	sum := new(big.Int).Add(c0, c1)
	sum.Mod(sum, orderN)
	if sum.Cmp(e) != 0 {
		return ErrInvalidProof
	}
	for b, cs := range []*big.Int{c0, c1} {
		As := []Point{bp.A0, bp.A1}[b]
		ss := []*big.Int{s0, s1}[b]
		shifted := ci.Sub(scalarBaseMul(big.NewInt(int64(b))))
		lhs := scalarMul(generatorH(), ss)
		rhs := As.Add(scalarMul(shifted, cs))
		if !lhs.IsValid() || !rhs.IsValid() || !pointsEqual(lhs, rhs) {
			return ErrInvalidProof
		}
	}
	return nil
}

// ProveLessThan proves 0 <= value < bound for c = value*G + blinding*H.
func ProveLessThan(docDigest []byte, c Commitment, bound *big.Int, value, blinding *big.Int, rnd io.Reader) (*RangeProof, error) {
	return proveLessThan(docDigest, nil, c, bound, value, blinding, rnd)
}

func proveLessThan(docDigest, ctx []byte, c Commitment, bound *big.Int, value, blinding *big.Int, rnd io.Reader) (*RangeProof, error) {
	if !c.IsValid() || bound == nil || bound.Sign() <= 0 || value == nil || blinding == nil || rnd == nil {
		return nil, ErrInvalidInput
	}
	if value.Sign() < 0 || value.Cmp(bound) >= 0 {
		return nil, fmt.Errorf("%w: only 0 <= value < bound can be proven", ErrInvalidInput)
	}
	k := bound.BitLen()
	if k > maxBoundBits {
		return nil, fmt.Errorf("%w: bound needs %d bits (max %d)", ErrInvalidInput, k, maxBoundBits)
	}
	d := new(big.Int).Sub(bound, big.NewInt(1))
	d.Sub(d, value)
	rD := new(big.Int).Neg(blinding)
	rD.Mod(rD, orderN)

	proof := &RangeProof{BitLen: k, Bits: make([]Point, k), BitProofs: make([]BitProof, k)}
	rsum := new(big.Int)
	for i := 0; i < k; i++ {
		bit := d.Bit(i)
		ri, err := randomScalar(rnd)
		if err != nil {
			return nil, err
		}
		proof.Bits[i] = Commit(big.NewInt(int64(bit)), ri) // #nosec G115 -- bit is 0 or 1
		bp, err := proveBitOr(docDigest, ctx, i, proof.Bits[i], bit, ri, rnd)
		if err != nil {
			return nil, err
		}
		proof.BitProofs[i] = *bp
		rsum.Add(rsum, new(big.Int).Lsh(ri, uint(i)))
		rsum.Mod(rsum, orderN)
	}

	D := Commit(d, rD) // D = Commit(bound-1,0) - C, since d = bound-1-value and rD = -blinding
	sum := bitSum(proof.Bits)
	W := D.Sub(sum)
	w := new(big.Int).Sub(rD, rsum)
	w.Mod(w, orderN)

	kR, err := randomScalar(rnd)
	if err != nil {
		return nil, err
	}
	R := scalarMul(generatorH(), kR)
	tr := newTranscript("range-close", docDigest, ctx, pointBytes(D), pointBytes(W), pointBytes(R))
	e := tr.challenge("range-close")
	s := new(big.Int).Mul(e, w)
	s.Add(s, kR)
	s.Mod(s, orderN)
	proof.R = R
	proof.S = encodeScalar(s)
	return proof, nil
}

// VerifyLessThan verifies a RangeProof for c and bound.
func VerifyLessThan(docDigest []byte, c Commitment, bound *big.Int, proof *RangeProof) error {
	return verifyLessThan(docDigest, nil, c, bound, proof)
}

func verifyLessThan(docDigest, ctx []byte, c Commitment, bound *big.Int, proof *RangeProof) error {
	if !c.IsValid() || bound == nil || bound.Sign() <= 0 || proof == nil {
		return ErrInvalidProof
	}
	k := bound.BitLen()
	if k > maxBoundBits {
		return ErrInvalidProof
	}
	if proof.BitLen != k || len(proof.Bits) != k || len(proof.BitProofs) != k || !proof.R.IsValid() {
		return ErrInvalidProof
	}
	for i := 0; i < k; i++ {
		if err := verifyBitOr(docDigest, ctx, i, proof.Bits[i], &proof.BitProofs[i]); err != nil {
			return err
		}
	}
	s, err := decodeScalar(proof.S)
	if err != nil {
		return ErrInvalidProof
	}
	D := Commit(new(big.Int).Sub(bound, big.NewInt(1)), big.NewInt(0)).Add(c.Neg())
	sum := bitSum(proof.Bits)
	W := D.Sub(sum)
	tr := newTranscript("range-close", docDigest, ctx, pointBytes(D), pointBytes(W), pointBytes(proof.R))
	e := tr.challenge("range-close")
	lhs := scalarMul(generatorH(), s)
	rhs := proof.R.Add(scalarMul(W, e))
	if !lhs.IsValid() || !rhs.IsValid() || !pointsEqual(lhs, rhs) {
		return ErrInvalidProof
	}
	return nil
}

// bitSum returns sum(2^i * bits[i]) - the homomorphic commitment to the
// decomposed integer.
func bitSum(bits []Point) Point {
	sum := infinity()
	two := big.NewInt(1)
	for _, b := range bits {
		sum = sum.Add(scalarMul(b, two))
		two = new(big.Int).Lsh(two, 1)
	}
	return sum
}
