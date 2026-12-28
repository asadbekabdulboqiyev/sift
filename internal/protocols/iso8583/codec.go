package iso8583

import (
	"encoding/binary"
	"fmt"
)

// encodeField encodes a single field value according to its spec.
// It returns the encoded bytes (including any length prefix).
func encodeField(de int, fs FieldSpec, value []byte) ([]byte, error) {
	switch fs.Type {
	case Numeric:
		return encodeNumeric(de, fs, value)
	case Alpha:
		return encodeAlpha(de, fs, value)
	case Binary:
		return encodeBinary(de, fs, value)
	case BCD:
		return encodeBCD(de, fs, value)
	default:
		return nil, fmt.Errorf("iso8583: marshal: DE %d (%s): unsupported field type %d", de, fs.Name, fs.Type)
	}
}

// decodeField decodes a single field value starting at off.
// It returns the decoded value, the offset immediately after the field, and any error.
func decodeField(de int, fs FieldSpec, raw []byte, off int) ([]byte, int, error) {
	switch fs.Type {
	case Numeric:
		return decodeNumeric(de, fs, raw, off)
	case Alpha:
		return decodeAlpha(de, fs, raw, off)
	case Binary:
		return decodeBinary(de, fs, raw, off)
	case BCD:
		return decodeBCD(de, fs, raw, off)
	default:
		return nil, off, fmt.Errorf("iso8583: unmarshal: DE %d (%s): unsupported field type %d", de, fs.Name, fs.Type)
	}
}

func encodeNumeric(de int, fs FieldSpec, value []byte) ([]byte, error) {
	if err := validateDigits(de, fs, value); err != nil {
		return nil, err
	}
	switch fs.Length {
	case Fixed:
		if len(value) != fs.MaxLen {
			return nil, fmt.Errorf("iso8583: marshal: DE %d (%s): fixed Numeric requires exactly %d digits, got %d", de, fs.Name, fs.MaxLen, len(value))
		}
		out := make([]byte, len(value))
		copy(out, value)
		return out, nil
	case LLVAR:
		if len(value) > fs.MaxLen {
			return nil, fmt.Errorf("iso8583: marshal: DE %d (%s): LLVAR Numeric length %d exceeds MaxLen %d", de, fs.Name, len(value), fs.MaxLen)
		}
		if len(value) > 99 {
			return nil, fmt.Errorf("iso8583: marshal: DE %d (%s): LLVAR length %d exceeds 99", de, fs.Name, len(value))
		}
		out := make([]byte, 1+len(value))
		out[0] = byte(len(value)) // #nosec G115 -- len(value) <= 99 is checked above.
		copy(out[1:], value)
		return out, nil
	case LLLVAR:
		if len(value) > fs.MaxLen {
			return nil, fmt.Errorf("iso8583: marshal: DE %d (%s): LLLVAR Numeric length %d exceeds MaxLen %d", de, fs.Name, len(value), fs.MaxLen)
		}
		if len(value) > 9999 {
			return nil, fmt.Errorf("iso8583: marshal: DE %d (%s): LLLVAR length %d exceeds 9999", de, fs.Name, len(value))
		}
		out := make([]byte, 2+len(value))
		binary.BigEndian.PutUint16(out[:2], uint16(len(value))) // #nosec G115 -- len(value) <= 9999 is checked above.
		copy(out[2:], value)
		return out, nil
	default:
		return nil, fmt.Errorf("iso8583: marshal: DE %d (%s): unknown length kind %d", de, fs.Name, fs.Length)
	}
}

func decodeNumeric(de int, fs FieldSpec, raw []byte, off int) ([]byte, int, error) {
	n, next, err := readLength(de, fs, raw, off)
	if err != nil {
		return nil, off, err
	}
	if n < 0 || n > fs.MaxLen {
		return nil, off, fmt.Errorf("iso8583: unmarshal: DE %d (%s): length %d outside [0,%d]", de, fs.Name, n, fs.MaxLen)
	}
	if next+n > len(raw) {
		return nil, off, fmt.Errorf("iso8583: unmarshal: DE %d (%s): truncated: need %d bytes at offset %d, have %d", de, fs.Name, n, next, len(raw)-next)
	}
	val := make([]byte, n)
	copy(val, raw[next:next+n])
	if err := validateDigits(de, fs, val); err != nil {
		return nil, off, fmt.Errorf("iso8583: unmarshal: %w", err)
	}
	return val, next + n, nil
}

func encodeAlpha(de int, fs FieldSpec, value []byte) ([]byte, error) {
	if err := validateASCII(de, fs, value); err != nil {
		return nil, err
	}
	switch fs.Length {
	case Fixed:
		if len(value) != fs.MaxLen {
			return nil, fmt.Errorf("iso8583: marshal: DE %d (%s): fixed Alpha requires exactly %d bytes, got %d", de, fs.Name, fs.MaxLen, len(value))
		}
		out := make([]byte, len(value))
		copy(out, value)
		return out, nil
	case LLVAR:
		if len(value) > fs.MaxLen {
			return nil, fmt.Errorf("iso8583: marshal: DE %d (%s): LLVAR Alpha length %d exceeds MaxLen %d", de, fs.Name, len(value), fs.MaxLen)
		}
		if len(value) > 99 {
			return nil, fmt.Errorf("iso8583: marshal: DE %d (%s): LLVAR length %d exceeds 99", de, fs.Name, len(value))
		}
		out := make([]byte, 1+len(value))
		out[0] = byte(len(value)) // #nosec G115 -- len(value) <= 99 is checked above.
		copy(out[1:], value)
		return out, nil
	case LLLVAR:
		if len(value) > fs.MaxLen {
			return nil, fmt.Errorf("iso8583: marshal: DE %d (%s): LLLVAR Alpha length %d exceeds MaxLen %d", de, fs.Name, len(value), fs.MaxLen)
		}
		if len(value) > 9999 {
			return nil, fmt.Errorf("iso8583: marshal: DE %d (%s): LLLVAR length %d exceeds 9999", de, fs.Name, len(value))
		}
		out := make([]byte, 2+len(value))
		binary.BigEndian.PutUint16(out[:2], uint16(len(value))) // #nosec G115 -- len(value) <= 9999 is checked above.
		copy(out[2:], value)
		return out, nil
	default:
		return nil, fmt.Errorf("iso8583: marshal: DE %d (%s): unknown length kind %d", de, fs.Name, fs.Length)
	}
}

func decodeAlpha(de int, fs FieldSpec, raw []byte, off int) ([]byte, int, error) {
	n, next, err := readLength(de, fs, raw, off)
	if err != nil {
		return nil, off, err
	}
	if n < 0 || n > fs.MaxLen {
		return nil, off, fmt.Errorf("iso8583: unmarshal: DE %d (%s): length %d outside [0,%d]", de, fs.Name, n, fs.MaxLen)
	}
	if next+n > len(raw) {
		return nil, off, fmt.Errorf("iso8583: unmarshal: DE %d (%s): truncated: need %d bytes at offset %d, have %d", de, fs.Name, n, next, len(raw)-next)
	}
	val := make([]byte, n)
	copy(val, raw[next:next+n])
	if err := validateASCII(de, fs, val); err != nil {
		return nil, off, fmt.Errorf("iso8583: unmarshal: %w", err)
	}
	return val, next + n, nil
}

func encodeBinary(de int, fs FieldSpec, value []byte) ([]byte, error) {
	switch fs.Length {
	case Fixed:
		if len(value) != fs.MaxLen {
			return nil, fmt.Errorf("iso8583: marshal: DE %d (%s): fixed Binary requires exactly %d bytes, got %d", de, fs.Name, fs.MaxLen, len(value))
		}
		out := make([]byte, len(value))
		copy(out, value)
		return out, nil
	case LLVAR:
		if len(value) > fs.MaxLen {
			return nil, fmt.Errorf("iso8583: marshal: DE %d (%s): LLVAR Binary length %d exceeds MaxLen %d", de, fs.Name, len(value), fs.MaxLen)
		}
		if len(value) > 99 {
			return nil, fmt.Errorf("iso8583: marshal: DE %d (%s): LLVAR length %d exceeds 99", de, fs.Name, len(value))
		}
		out := make([]byte, 1+len(value))
		out[0] = byte(len(value)) // #nosec G115 -- len(value) <= 99 is checked above.
		copy(out[1:], value)
		return out, nil
	case LLLVAR:
		if len(value) > fs.MaxLen {
			return nil, fmt.Errorf("iso8583: marshal: DE %d (%s): LLLVAR Binary length %d exceeds MaxLen %d", de, fs.Name, len(value), fs.MaxLen)
		}
		if len(value) > 9999 {
			return nil, fmt.Errorf("iso8583: marshal: DE %d (%s): LLLVAR length %d exceeds 9999", de, fs.Name, len(value))
		}
		out := make([]byte, 2+len(value))
		binary.BigEndian.PutUint16(out[:2], uint16(len(value))) // #nosec G115 -- len(value) <= 9999 is checked above.
		copy(out[2:], value)
		return out, nil
	default:
		return nil, fmt.Errorf("iso8583: marshal: DE %d (%s): unknown length kind %d", de, fs.Name, fs.Length)
	}
}

func decodeBinary(de int, fs FieldSpec, raw []byte, off int) ([]byte, int, error) {
	n, next, err := readLength(de, fs, raw, off)
	if err != nil {
		return nil, off, err
	}
	if n < 0 || n > fs.MaxLen {
		return nil, off, fmt.Errorf("iso8583: unmarshal: DE %d (%s): length %d outside [0,%d]", de, fs.Name, n, fs.MaxLen)
	}
	if next+n > len(raw) {
		return nil, off, fmt.Errorf("iso8583: unmarshal: DE %d (%s): truncated: need %d bytes at offset %d, have %d", de, fs.Name, n, next, len(raw)-next)
	}
	val := make([]byte, n)
	copy(val, raw[next:next+n])
	return val, next + n, nil
}

// BCD encoding: fixed-length only (validated by validateSpec). MaxLen is the
// number of digits. The wire size is ceil(MaxLen/2) bytes. Digits are packed
// high-nibble first; if MaxLen is odd, the final low nibble must be 0 (a
// left-padding '0' digit in the canonical representation).
func encodeBCD(de int, fs FieldSpec, value []byte) ([]byte, error) {
	if fs.Length != Fixed {
		return nil, fmt.Errorf("iso8583: marshal: DE %d (%s): BCD only supported for fixed-length fields", de, fs.Name)
	}
	wantBytes := (fs.MaxLen + 1) / 2
	if len(value) != wantBytes {
		return nil, fmt.Errorf("iso8583: marshal: DE %d (%s): fixed BCD requires exactly %d bytes (%d digits), got %d bytes", de, fs.Name, wantBytes, fs.MaxLen, len(value))
	}
	// Validate nibbles are digits. For odd MaxLen, the low nibble of the last
	// byte is a padding nibble and must be 0.
	for i := 0; i < len(value); i++ {
		hi := value[i] >> 4
		lo := value[i] & 0x0F
		if hi > 9 {
			return nil, fmt.Errorf("iso8583: marshal: DE %d (%s): invalid BCD high nibble 0x%X at byte %d", de, fs.Name, hi, i)
		}
		last := i == len(value)-1
		if last && fs.MaxLen%2 == 1 {
			if lo != 0 {
				return nil, fmt.Errorf("iso8583: marshal: DE %d (%s): invalid BCD padding low nibble 0x%X at final byte (odd digit count)", de, fs.Name, lo)
			}
			continue
		}
		if lo > 9 {
			return nil, fmt.Errorf("iso8583: marshal: DE %d (%s): invalid BCD low nibble 0x%X at byte %d", de, fs.Name, lo, i)
		}
	}
	out := make([]byte, len(value))
	copy(out, value)
	return out, nil
}

func decodeBCD(de int, fs FieldSpec, raw []byte, off int) ([]byte, int, error) {
	if fs.Length != Fixed {
		return nil, off, fmt.Errorf("iso8583: unmarshal: DE %d (%s): BCD only supported for fixed-length fields", de, fs.Name)
	}
	n := (fs.MaxLen + 1) / 2
	if off+n > len(raw) {
		return nil, off, fmt.Errorf("iso8583: unmarshal: DE %d (%s): truncated: need %d bytes at offset %d, have %d", de, fs.Name, n, off, len(raw)-off)
	}
	val := make([]byte, n)
	copy(val, raw[off:off+n])
	for i := 0; i < len(val); i++ {
		hi := val[i] >> 4
		lo := val[i] & 0x0F
		if hi > 9 {
			return nil, off, fmt.Errorf("iso8583: unmarshal: DE %d (%s): invalid BCD high nibble 0x%X at byte %d", de, fs.Name, hi, i)
		}
		last := i == len(val)-1
		if last && fs.MaxLen%2 == 1 {
			if lo != 0 {
				return nil, off, fmt.Errorf("iso8583: unmarshal: DE %d (%s): invalid BCD padding low nibble 0x%X at final byte (odd digit count)", de, fs.Name, lo)
			}
			continue
		}
		if lo > 9 {
			return nil, off, fmt.Errorf("iso8583: unmarshal: DE %d (%s): invalid BCD low nibble 0x%X at byte %d", de, fs.Name, lo, i)
		}
	}
	return val, off + n, nil
}

// readLength returns the payload length (in bytes) for a field and the offset
// of the payload start. For fixed fields the length is MaxLen (or packed size
// for BCD) and off is unchanged.
func readLength(de int, fs FieldSpec, raw []byte, off int) (n int, next int, err error) {
	switch fs.Length {
	case Fixed:
		switch fs.Type {
		case BCD:
			return (fs.MaxLen + 1) / 2, off, nil
		default:
			return fs.MaxLen, off, nil
		}
	case LLVAR:
		if off >= len(raw) {
			return 0, off, fmt.Errorf("iso8583: unmarshal: DE %d (%s): truncated LLVAR length prefix", de, fs.Name)
		}
		n = int(raw[off])
		if n > 99 {
			return 0, off, fmt.Errorf("iso8583: unmarshal: DE %d (%s): LLVAR length prefix %d exceeds 99", de, fs.Name, n)
		}
		return n, off + 1, nil
	case LLLVAR:
		if off+2 > len(raw) {
			return 0, off, fmt.Errorf("iso8583: unmarshal: DE %d (%s): truncated LLLVAR length prefix", de, fs.Name)
		}
		n = int(binary.BigEndian.Uint16(raw[off : off+2]))
		if n > 9999 {
			// uint16 can't exceed 9999 in this branch, but keep the guard explicit.
			return 0, off, fmt.Errorf("iso8583: unmarshal: DE %d (%s): LLLVAR length prefix %d exceeds 9999", de, fs.Name, n)
		}
		return n, off + 2, nil
	default:
		return 0, off, fmt.Errorf("iso8583: unmarshal: DE %d (%s): unknown length kind %d", de, fs.Name, fs.Length)
	}
}

func validateDigits(de int, fs FieldSpec, value []byte) error {
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c < '0' || c > '9' {
			return fmt.Errorf("iso8583: marshal: DE %d (%s): invalid digit 0x%02X at index %d", de, fs.Name, c, i)
		}
	}
	return nil
}

func validateASCII(de int, fs FieldSpec, value []byte) error {
	for i := 0; i < len(value); i++ {
		c := value[i]
		// Allow printable ASCII and space; reject control chars and high bytes.
		if c < 0x20 || c > 0x7E {
			return fmt.Errorf("iso8583: marshal: DE %d (%s): invalid ASCII byte 0x%02X at index %d", de, fs.Name, c, i)
		}
	}
	return nil
}
