package zkp

import (
	"io"
	"math/big"
)

// KnowledgeProof is a Fiat-Shamir Schnorr proof of knowledge of an opening
// (value, blinding) of a Pedersen commitment C = value*G + blinding*H.
//
// Verification equation: s_value*G + s_blinding*H = R + e*C, where
// e = H("sift-zkp/v1/schnorr-knowledge" || docDigest || ctx || C || R) mod N.
type KnowledgeProof struct {
	R         Point  `json:"r"`
	SValue    string `json:"s_value"`    // hex scalar
	SBlinding string `json:"s_blinding"` // hex scalar
}

// EqualityProof is a Fiat-Shamir Schnorr proof that C commits to the public
// value v with a known blinding r, i.e. C - v*G = r*H.
//
// Verification equation: s*H = R + e*(C - v*G).
type EqualityProof struct {
	R Point  `json:"r"`
	S string `json:"s"`
}

// ProveKnowledge produces a NIZK proof of knowledge of the opening (value,
// blinding) of c, bound to docDigest.
func ProveKnowledge(docDigest []byte, c Commitment, value, blinding *big.Int, rnd io.Reader) (*KnowledgeProof, error) {
	return proveKnowledge(docDigest, nil, c, value, blinding, rnd)
}

func proveKnowledge(docDigest, ctx []byte, c Commitment, value, blinding *big.Int, rnd io.Reader) (*KnowledgeProof, error) {
	if !c.IsValid() {
		return nil, ErrInvalidPoint
	}
	if rnd == nil {
		return nil, ErrInvalidInput
	}
	if value == nil || blinding == nil {
		return nil, ErrInvalidInput
	}
	v := new(big.Int).Mod(value, orderN)
	r := new(big.Int).Mod(blinding, orderN)

	kv, err := randomScalar(rnd)
	if err != nil {
		return nil, err
	}
	kr, err := randomScalar(rnd)
	if err != nil {
		return nil, err
	}
	R := scalarBaseMul(kv).Add(scalarMul(generatorH(), kr))
	if !R.IsValid() {
		return nil, ErrInvalidProof
	}

	t := newTranscript("schnorr-knowledge", docDigest, ctx,
		[]byte(encodeCoord(c.X)+":"+encodeCoord(c.Y)),
		[]byte(encodeCoord(R.X)+":"+encodeCoord(R.Y)))
	e := t.challenge("knowledge")

	sv := new(big.Int).Mul(e, v)
	sv.Add(sv, kv)
	sv.Mod(sv, orderN)
	sr := new(big.Int).Mul(e, r)
	sr.Add(sr, kr)
	sr.Mod(sr, orderN)

	return &KnowledgeProof{
		R:         R,
		SValue:    encodeScalar(sv),
		SBlinding: encodeScalar(sr),
	}, nil
}

// VerifyKnowledge verifies a KnowledgeProof against c and docDigest.
func VerifyKnowledge(docDigest []byte, c Commitment, proof *KnowledgeProof) error {
	return verifyKnowledge(docDigest, nil, c, proof)
}

func verifyKnowledge(docDigest, ctx []byte, c Commitment, proof *KnowledgeProof) error {
	if !c.IsValid() || proof == nil || !proof.R.IsValid() {
		return ErrInvalidProof
	}
	sv, err := decodeScalar(proof.SValue)
	if err != nil {
		return ErrInvalidProof
	}
	sr, err := decodeScalar(proof.SBlinding)
	if err != nil {
		return ErrInvalidProof
	}

	t := newTranscript("schnorr-knowledge", docDigest, ctx,
		[]byte(encodeCoord(c.X)+":"+encodeCoord(c.Y)),
		[]byte(encodeCoord(proof.R.X)+":"+encodeCoord(proof.R.Y)))
	e := t.challenge("knowledge")

	lhs := scalarBaseMul(sv).Add(scalarMul(generatorH(), sr))
	rhs := proof.R.Add(scalarMul(c, e))
	if !lhs.IsValid() || !rhs.IsValid() || !pointsEqual(lhs, rhs) {
		return ErrInvalidProof
	}
	return nil
}

func proveEquality(docDigest, ctx []byte, c Commitment, publicValue, blinding *big.Int, rnd io.Reader) (*EqualityProof, error) {
	if !c.IsValid() || rnd == nil || blinding == nil || publicValue == nil {
		return nil, ErrInvalidInput
	}
	r := new(big.Int).Mod(blinding, orderN)
	v := new(big.Int).Mod(publicValue, orderN)

	k, err := randomScalar(rnd)
	if err != nil {
		return nil, err
	}
	R := scalarMul(generatorH(), k)
	if !R.IsValid() {
		return nil, ErrInvalidProof
	}

	t := newTranscript("schnorr-equality", docDigest, ctx,
		[]byte(encodeCoord(c.X)+":"+encodeCoord(c.Y)),
		[]byte(encodeScalar(v)),
		[]byte(encodeCoord(R.X)+":"+encodeCoord(R.Y)))
	e := t.challenge("equality")

	s := new(big.Int).Mul(e, r)
	s.Add(s, k)
	s.Mod(s, orderN)

	return &EqualityProof{R: R, S: encodeScalar(s)}, nil
}

func verifyEquality(docDigest, ctx []byte, c Commitment, publicValue *big.Int, proof *EqualityProof) error {
	if !c.IsValid() || proof == nil || !proof.R.IsValid() || publicValue == nil {
		return ErrInvalidProof
	}
	s, err := decodeScalar(proof.S)
	if err != nil {
		return ErrInvalidProof
	}
	v := new(big.Int).Mod(publicValue, orderN)

	t := newTranscript("schnorr-equality", docDigest, ctx,
		[]byte(encodeCoord(c.X)+":"+encodeCoord(c.Y)),
		[]byte(encodeScalar(v)),
		[]byte(encodeCoord(proof.R.X)+":"+encodeCoord(proof.R.Y)))
	e := t.challenge("equality")

	// C - v*G = r*H; check s*H = R + e*(C - v*G).
	shifted := c.Sub(scalarBaseMul(v))
	lhs := scalarMul(generatorH(), s)
	rhs := proof.R.Add(scalarMul(shifted, e))
	if !lhs.IsValid() || !rhs.IsValid() || !pointsEqual(lhs, rhs) {
		return ErrInvalidProof
	}
	return nil
}
