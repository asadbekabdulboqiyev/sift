package zkp

// statement.go - the "Redacted ZK-Audit Proof" bundle.
//
// An operator proves compliance claims (error_rate < 0.1%, p99 < 50ms,
// critical findings == 0) over committed values: the verifier sees names,
// comparators, bounds and Pedersen commitments - never the measured values,
// the target address or any finding detail. Every proof is bound to the
// document digest of the sealed certificate it attests to.

import (
	"io"
	"math/big"
)

// Comparators a claim can use.
const (
	CompareLT = "lt" // value < bound
	CompareLE = "le" // value <= bound
	CompareEQ = "eq" // value == bound
)

// StatementVersion is the wire version of StatementProof.
const StatementVersion = 1

// Claim is the secret side: the measured value and its blinding factor.
// Value and Blinding never serialize (json:"-").
type Claim struct {
	Name       string   `json:"name"`
	Comparator string   `json:"comparator"`
	Bound      *big.Int `json:"bound"`
	Value      *big.Int `json:"-"`
	Blinding   *big.Int `json:"-"`
}

// PublicClaim is what a verifier sees.
type PublicClaim struct {
	Name       string   `json:"name"`
	Comparator string   `json:"comparator"`
	Bound      *big.Int `json:"bound"`
	Commitment Point    `json:"commitment"`
}

// Statement is the operator's input.
type Statement struct {
	DocDigest []byte  `json:"doc_digest"`
	Claims    []Claim `json:"claims"`
}

// PublicStatement is the redacted statement the proof verifies against.
type PublicStatement struct {
	DocDigest []byte        `json:"doc_digest"`
	Claims    []PublicClaim `json:"claims"`
}

// ClaimProof holds exactly one proof per claim, matching its comparator.
type ClaimProof struct {
	Knowledge *KnowledgeProof `json:"knowledge,omitempty"`
	Equality  *EqualityProof  `json:"equality,omitempty"`
	Range     *RangeProof     `json:"range,omitempty"`
}

// StatementProof is the proof list.
type StatementProof struct {
	Version int          `json:"version"`
	Items   []ClaimProof `json:"items"`
}

// RedactedProof is the complete public artifact: commitments, bounds and the
// proofs. It never carries a raw value.
type RedactedProof struct {
	Statement PublicStatement `json:"statement"`
	Proof     StatementProof  `json:"proof"`
}

// claimContext domain-separates each claim's proofs.
func claimContext(name, comparator string) []byte {
	return []byte("claim/" + name + "/" + comparator)
}

// effectiveBound is the bound the range proof checks: le is lt with bound+1.
func effectiveBound(comparator string, bound *big.Int) *big.Int {
	if comparator == CompareLE {
		return new(big.Int).Add(bound, big.NewInt(1))
	}
	return bound
}

// ProveStatement commits every claim and proves it.
func ProveStatement(st Statement, rnd io.Reader) (*PublicStatement, *StatementProof, error) {
	if rnd == nil || len(st.Claims) == 0 {
		return nil, nil, ErrInvalidInput
	}
	ps := &PublicStatement{DocDigest: st.DocDigest}
	proof := &StatementProof{Version: StatementVersion, Items: make([]ClaimProof, len(st.Claims))}
	for i, cl := range st.Claims {
		if cl.Value == nil || cl.Blinding == nil || cl.Bound == nil || cl.Name == "" {
			return nil, nil, ErrInvalidInput
		}
		c := Commit(cl.Value, cl.Blinding)
		ps.Claims = append(ps.Claims, PublicClaim{
			Name: cl.Name, Comparator: cl.Comparator,
			Bound: new(big.Int).Set(cl.Bound), Commitment: c,
		})
		ctx := claimContext(cl.Name, cl.Comparator)
		switch cl.Comparator {
		case CompareLT, CompareLE:
			p, err := proveLessThan(st.DocDigest, ctx, c, effectiveBound(cl.Comparator, cl.Bound), cl.Value, cl.Blinding, rnd)
			if err != nil {
				return nil, nil, err
			}
			proof.Items[i].Range = p
		case CompareEQ:
			p, err := proveEquality(st.DocDigest, ctx, c, cl.Bound, cl.Blinding, rnd)
			if err != nil {
				return nil, nil, err
			}
			proof.Items[i].Equality = p
		default:
			return nil, nil, ErrInvalidInput
		}
	}
	return ps, proof, nil
}

// VerifyStatement checks a public statement against its proof.
func VerifyStatement(ps PublicStatement, proof *StatementProof) error {
	if proof == nil || proof.Version != StatementVersion || len(ps.Claims) == 0 || len(ps.Claims) != len(proof.Items) {
		return ErrInvalidProof
	}
	for i, pc := range ps.Claims {
		if !pc.Commitment.IsValid() || pc.Bound == nil || pc.Bound.Sign() < 0 || pc.Name == "" {
			return ErrInvalidProof
		}
		ctx := claimContext(pc.Name, pc.Comparator)
		item := proof.Items[i]
		switch pc.Comparator {
		case CompareLT, CompareLE:
			if item.Range == nil || item.Equality != nil || item.Knowledge != nil {
				return ErrInvalidProof
			}
			if err := verifyLessThan(ps.DocDigest, ctx, pc.Commitment, effectiveBound(pc.Comparator, pc.Bound), item.Range); err != nil {
				return err
			}
		case CompareEQ:
			if item.Equality == nil || item.Range != nil || item.Knowledge != nil {
				return ErrInvalidProof
			}
			if err := verifyEquality(ps.DocDigest, ctx, pc.Commitment, pc.Bound, item.Equality); err != nil {
				return err
			}
		default:
			return ErrInvalidProof
		}
	}
	return nil
}

// ProveRedacted produces the one-piece public artifact.
func ProveRedacted(st Statement, rnd io.Reader) (*RedactedProof, error) {
	ps, proof, err := ProveStatement(st, rnd)
	if err != nil {
		return nil, err
	}
	return &RedactedProof{Statement: *ps, Proof: *proof}, nil
}

// VerifyRedacted verifies the one-piece public artifact.
func VerifyRedacted(rp *RedactedProof) error {
	if rp == nil {
		return ErrInvalidProof
	}
	return VerifyStatement(rp.Statement, &rp.Proof)
}
