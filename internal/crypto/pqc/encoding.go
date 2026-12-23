package pqc

import (
	"encoding/binary"
	"fmt"
)

// MarshalBinary encodes the public key as a versioned, length-prefixed
// binary envelope. The format is:
//
//	version(1) | n(2) | len1(4) | c1 | len2(4) | c2 | len3(4) | c3
//
// where n=3 and components are ordered: Ed25519, ML-DSA-65, SLH-DSA.
func (p *PublicKey) MarshalBinary() ([]byte, error) {
	if p == nil {
		return nil, fmt.Errorf("%w: nil public key", ErrInvalidKey)
	}
	if err := validatePublicKey(p); err != nil {
		return nil, err
	}
	return marshalEnvelope(p.Ed25519, p.MLDSA65, p.SLHDSA), nil
}

// UnmarshalBinary decodes a public key envelope produced by
// MarshalBinary. It rejects wrong versions, malformed lengths, trailing
// bytes, and oversized components.
func (p *PublicKey) UnmarshalBinary(data []byte) error {
	if p == nil {
		return fmt.Errorf("%w: nil receiver", ErrInvalidKey)
	}
	parts, err := unmarshalEnvelope(data, 3)
	if err != nil {
		return err
	}
	decoded := &PublicKey{
		Ed25519: append([]byte(nil), parts[0]...),
		MLDSA65: append([]byte(nil), parts[1]...),
		SLHDSA:  append([]byte(nil), parts[2]...),
	}
	if err := validatePublicKey(decoded); err != nil {
		return err
	}
	*p = *decoded
	return nil
}

// MarshalBinary encodes the signature as a versioned, length-prefixed
// binary envelope. Component order: Ed25519, ML-DSA-65, SLH-DSA.
func (s *Signature) MarshalBinary() ([]byte, error) {
	if s == nil {
		return nil, fmt.Errorf("%w: nil signature", ErrVerifyFailed)
	}
	if err := validateSignature(s); err != nil {
		return nil, err
	}
	return marshalEnvelope(s.Ed25519, s.MLDSA65, s.SLHDSA), nil
}

// UnmarshalBinary decodes a signature envelope produced by
// MarshalBinary. It rejects wrong versions, malformed lengths, trailing
// bytes, and oversized components.
func (s *Signature) UnmarshalBinary(data []byte) error {
	if s == nil {
		return fmt.Errorf("%w: nil receiver", ErrVerifyFailed)
	}
	parts, err := unmarshalEnvelope(data, 3)
	if err != nil {
		return err
	}
	decoded := &Signature{
		Ed25519: append([]byte(nil), parts[0]...),
		MLDSA65: append([]byte(nil), parts[1]...),
		SLHDSA:  append([]byte(nil), parts[2]...),
	}
	if err := validateSignature(decoded); err != nil {
		return err
	}
	*s = *decoded
	return nil
}

func marshalEnvelope(parts ...[]byte) []byte {
	size := 1 + 2 // version + component count
	for _, p := range parts {
		size += 4 + len(p)
	}
	out := make([]byte, 0, size)
	out = append(out, envelopeVersion)
	out = binary.BigEndian.AppendUint16(out, uint16(len(parts))) // #nosec G115 -- parts is the fixed envelope component count
	for _, p := range parts {
		out = binary.BigEndian.AppendUint32(out, uint32(len(p))) // #nosec G115 -- component length is capped by maxComponentSize
		out = append(out, p...)
	}
	return out
}

func unmarshalEnvelope(data []byte, wantParts int) ([][]byte, error) {
	if len(data) < 3 {
		return nil, fmt.Errorf("%w: too short", ErrMalformed)
	}
	if data[0] != envelopeVersion {
		return nil, fmt.Errorf("%w: unsupported version %d", ErrMalformed, data[0])
	}
	n := int(binary.BigEndian.Uint16(data[1:3]))
	if n != wantParts {
		return nil, fmt.Errorf("%w: component count %d", ErrMalformed, n)
	}
	off := 3
	parts := make([][]byte, 0, n)
	total := 0
	for i := 0; i < n; i++ {
		if len(data)-off < 4 {
			return nil, fmt.Errorf("%w: truncated length prefix", ErrMalformed)
		}
		l := int(binary.BigEndian.Uint32(data[off : off+4]))
		off += 4
		if l < 0 || l > maxComponentSize {
			return nil, fmt.Errorf("%w: component %d size %d", ErrMalformed, i, l)
		}
		if len(data)-off < l {
			return nil, fmt.Errorf("%w: truncated component %d", ErrMalformed, i)
		}
		total += l
		if total > maxSignatureTotal {
			return nil, fmt.Errorf("%w: envelope too large", ErrMalformed)
		}
		parts = append(parts, data[off:off+l])
		off += l
	}
	if off != len(data) {
		return nil, fmt.Errorf("%w: trailing bytes", ErrMalformed)
	}
	return parts, nil
}
