package iso8583

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
)

// Message is a decoded ISO 8583 message.
//
// MTI is the 4-digit Message Type Indicator (ASCII digits, e.g. "0200").
//
// Fields holds data elements keyed by DE number (2..192). Values are stored in
// their canonical decoded form:
//   - Numeric: ASCII digits. Fixed fields are exactly MaxLen bytes (left-padded
//     with '0' on the wire; the caller must supply the padded value so the
//     round-trip is lossless). Variable fields are 1..MaxLen bytes.
//   - Alpha: ASCII bytes. Fixed fields are exactly MaxLen bytes (right-padded
//     with spaces on the wire; caller supplies the padded value). Variable
//     fields are 0..MaxLen bytes.
//   - Binary: raw bytes. Fixed fields are exactly MaxLen bytes. Variable fields
//     are 0..MaxLen bytes.
//   - BCD: packed BCD bytes (two digits per byte, high nibble first). Fixed
//     fields are exactly ceil(MaxLen/2) bytes.
//
// Storing canonical (already-padded / already-packed) values keeps Marshal and
// Unmarshal inverse operations without guessing padding rules.
type Message struct {
	MTI    string
	Fields map[int][]byte
}

// Marshal encodes an ISO 8583 message into its wire representation.
//
// Wire format (this engine, "binary bitmap + ASCII/byte fields"):
//   - MTI: 4 ASCII bytes.
//   - Primary bitmap: 8 bytes. Bit 1 (MSB of byte 0) indicates a secondary
//     bitmap is present.
//   - Secondary bitmap: 8 bytes, present only when any DE in 65..128 is set or
//     when the tertiary bitmap is present. Bit 65 (MSB of byte 0 of the
//     secondary bitmap) indicates a tertiary bitmap is present.
//   - Tertiary bitmap: 8 bytes, present only when any DE in 129..192 is set.
//   - Fields in ascending DE number order, each encoded per its FieldSpec.
//
// Marshal rejects messages that cannot be encoded unambiguously.
func Marshal(m Message, spec Spec) ([]byte, error) {
	if err := validateMTI(m.MTI); err != nil {
		return nil, err
	}
	if spec == nil {
		return nil, errors.New("iso8583: marshal: nil spec")
	}

	// Collect and validate field numbers.
	des := make([]int, 0, len(m.Fields))
	for de := range m.Fields {
		des = append(des, de)
	}
	sort.Ints(des)

	for _, de := range des {
		if de < 2 || de > 192 {
			return nil, fmt.Errorf("iso8583: marshal: DE %d: field number out of range [2,192]", de)
		}
		fs, ok := spec[de]
		if !ok {
			return nil, fmt.Errorf("iso8583: marshal: DE %d: not defined in spec", de)
		}
		if err := validateSpec(de, fs); err != nil {
			return nil, fmt.Errorf("iso8583: marshal: %w", err)
		}
	}

	// Build bitmap.
	var primary, secondary, tertiary uint64
	needSecondary := false
	needTertiary := false
	for _, de := range des {
		switch {
		case de >= 2 && de <= 64:
			primary |= 1 << uint(64-de)
		case de >= 65 && de <= 128:
			secondary |= 1 << uint(128-de)
			needSecondary = true
		case de >= 129 && de <= 192:
			tertiary |= 1 << uint(192-de)
			needSecondary = true
			needTertiary = true
		}
	}
	if needSecondary {
		primary |= 1 << 63 // bit 1
	}
	if needTertiary {
		secondary |= 1 << 63 // bit 65
	}
	// A secondary bitmap with only bit 65 set is legal (tertiary present but no
	// DE 65..128). A tertiary bitmap is only present when bit 65 is set.

	// Pre-size: MTI + bitmaps + payload.
	size := 4 + 8
	if needSecondary {
		size += 8
	}
	if needTertiary {
		size += 8
	}

	// Encode fields into a temporary buffer to know total size and to avoid
	// emitting a partial header on error.
	payload := make([]byte, 0, size+64)
	for _, de := range des {
		fs := spec[de]
		enc, err := encodeField(de, fs, m.Fields[de])
		if err != nil {
			return nil, err
		}
		payload = append(payload, enc...)
	}

	out := make([]byte, 0, size+len(payload))
	out = append(out, m.MTI...)
	out = appendU64(out, primary)
	if needSecondary {
		out = appendU64(out, secondary)
	}
	if needTertiary {
		out = appendU64(out, tertiary)
	}
	out = append(out, payload...)
	return out, nil
}

// Unmarshal decodes an ISO 8583 wire message using spec.
//
// It returns a fully-decoded Message only on success. On any error it returns
// a zero Message and a non-nil error (no partial message is exposed) so callers
// cannot accidentally act on attacker-controlled partial state.
func Unmarshal(raw []byte, spec Spec) (Message, error) {
	m, err := unmarshal(raw, spec)
	if err != nil {
		return Message{}, err
	}
	return m, nil
}

func unmarshal(raw []byte, spec Spec) (Message, error) {
	if spec == nil {
		return Message{}, errors.New("iso8583: unmarshal: nil spec")
	}
	if len(raw) < 4+8 {
		return Message{}, fmt.Errorf("iso8583: unmarshal: message too short (%d bytes): need at least MTI+primary bitmap", len(raw))
	}

	mti := string(raw[:4])
	if err := validateMTI(mti); err != nil {
		return Message{}, fmt.Errorf("iso8583: unmarshal: %w", err)
	}
	off := 4

	primary, err := readU64(raw, off)
	if err != nil {
		return Message{}, fmt.Errorf("iso8583: unmarshal: primary bitmap: %w", err)
	}
	off += 8

	var secondary, tertiary uint64
	needSecondary := primary&(1<<63) != 0
	needTertiary := false
	if needSecondary {
		secondary, err = readU64(raw, off)
		if err != nil {
			return Message{}, fmt.Errorf("iso8583: unmarshal: secondary bitmap indicated but %w", err)
		}
		off += 8
		needTertiary = secondary&(1<<63) != 0
		if needTertiary {
			tertiary, err = readU64(raw, off)
			if err != nil {
				return Message{}, fmt.Errorf("iso8583: unmarshal: tertiary bitmap indicated but %w", err)
			}
			off += 8
		}
	}

	// Collect set bits in ascending DE order. Bit 1/65/129 are bitmap
	// extension markers, not data elements.
	des := make([]int, 0, 64)
	for bit := 2; bit <= 64; bit++ {
		if primary&(1<<uint(64-bit)) != 0 {
			des = append(des, bit)
		}
	}
	if needSecondary {
		for bit := 66; bit <= 128; bit++ {
			if secondary&(1<<uint(128-bit)) != 0 {
				des = append(des, bit)
			}
		}
	}
	if needTertiary {
		// Bit 129 is the extension marker for a 4th bitmap, which this engine
		// does not support (ISO 8583:1987 defines up to 192 data elements).
		if tertiary&(1<<63) != 0 {
			return Message{}, fmt.Errorf("iso8583: unmarshal: quaternary bitmap indicated (bit 129 set) but not supported")
		}
		for bit := 130; bit <= 192; bit++ {
			if tertiary&(1<<uint(192-bit)) != 0 {
				des = append(des, bit)
			}
		}
	}

	fields := make(map[int][]byte, len(des))
	for _, de := range des {
		fs, ok := spec[de]
		if !ok {
			return Message{}, fmt.Errorf("iso8583: unmarshal: DE %d: present in bitmap but not defined in spec", de)
		}
		if err := validateSpec(de, fs); err != nil {
			return Message{}, fmt.Errorf("iso8583: unmarshal: %w", err)
		}
		val, next, err := decodeField(de, fs, raw, off)
		if err != nil {
			return Message{}, err
		}
		fields[de] = val
		off = next
	}

	if off != len(raw) {
		return Message{}, fmt.Errorf("iso8583: unmarshal: trailing bytes: consumed %d of %d", off, len(raw))
	}

	return Message{MTI: mti, Fields: fields}, nil
}

func validateMTI(mti string) error {
	if len(mti) != 4 {
		return fmt.Errorf("iso8583: invalid MTI %q: length must be 4", mti)
	}
	for i := 0; i < 4; i++ {
		c := mti[i]
		if c < '0' || c > '9' {
			return fmt.Errorf("iso8583: invalid MTI %q: non-digit at position %d", mti, i)
		}
	}
	return nil
}

func appendU64(dst []byte, v uint64) []byte {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	return append(dst, buf[:]...)
}

func readU64(raw []byte, off int) (uint64, error) {
	if off < 0 || off+8 > len(raw) {
		return 0, fmt.Errorf("truncated: need 8 bytes at offset %d, have %d", off, len(raw)-off)
	}
	return binary.BigEndian.Uint64(raw[off : off+8]), nil
}
