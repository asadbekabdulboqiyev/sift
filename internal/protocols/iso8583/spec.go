package iso8583

import "fmt"

// FieldType describes how a data element's value is encoded on the wire.
//
// Encoding decisions (documented so tests and callers share one contract):
//   - Numeric: ASCII digits '0'-'9'. Fixed-width values are left-padded with
//     '0' to MaxLen. LLVAR/LLLVAR values carry their actual digit count.
//   - Alpha: ASCII bytes. Fixed-width values are right-padded with spaces to
//     MaxLen. LLVAR/LLLVAR values carry their actual byte count.
//   - Binary: opaque bytes. Fixed-width values are exactly MaxLen bytes.
//     LLVAR/LLLVAR values carry their actual byte count.
//   - BCD: packed BCD (two digits per byte, high nibble first). Fixed-width
//     values are left-padded with '0' to MaxLen digits and occupy
//     ceil(MaxLen/2) bytes. BCD is only valid with Fixed length in this
//     engine; variable-length BCD requires an out-of-band digit-count rule
//     that ISO 8583 does not standardize, so we reject it at marshal time.
type FieldType uint8

const (
	// Numeric is an ASCII digit field.
	Numeric FieldType = iota + 1
	// Alpha is an ASCII field (letters, digits, spaces, punctuation).
	Alpha
	// Binary is an opaque byte field.
	Binary
	// BCD is a packed binary-coded-decimal field (fixed width only).
	BCD
)

func (t FieldType) String() string {
	switch t {
	case Numeric:
		return "Numeric"
	case Alpha:
		return "Alpha"
	case Binary:
		return "Binary"
	case BCD:
		return "BCD"
	default:
		return fmt.Sprintf("FieldType(%d)", uint8(t))
	}
}

// LengthKind describes how a data element's length is encoded on the wire.
type LengthKind uint8

const (
	// Fixed means the value has exactly MaxLen characters/digits/bytes as
	// defined by the field type.
	Fixed LengthKind = iota + 1
	// LLVAR means a 1-byte unsigned length prefix gives the number of payload
	// bytes that follow. The payload length must be in [0, MaxLen] and <= 99.
	LLVAR
	// LLLVAR means a 2-byte big-endian unsigned length prefix gives the number
	// of payload bytes that follow. The payload length must be in [0, MaxLen]
	// and <= 9999.
	LLLVAR
)

func (k LengthKind) String() string {
	switch k {
	case Fixed:
		return "Fixed"
	case LLVAR:
		return "LLVAR"
	case LLLVAR:
		return "LLLVAR"
	default:
		return fmt.Sprintf("LengthKind(%d)", uint8(k))
	}
}

// FieldSpec describes a single ISO 8583 data element.
type FieldSpec struct {
	// Name is a human-readable label used in error messages.
	Name string
	// Type is the wire encoding of the value.
	Type FieldType
	// Length is the length encoding (fixed or variable).
	Length LengthKind
	// MaxLen is the maximum length. For Numeric/Alpha/Binary it is counted in
	// bytes (ASCII chars or raw bytes). For BCD it is counted in digits.
	MaxLen int
}

// Spec maps ISO 8583 data element numbers to their field specifications.
// DE numbers are 2..128 (primary+secondary bitmap) or 2..192 (with tertiary).
type Spec map[int]FieldSpec

// DefaultSpec returns a Spec for common ISO 8583:1987 data elements used in
// card-processing switch testing. Lengths follow the 1987 numeric/alpha/binary
// conventions; callers may copy and override fields for scheme-specific
// dialects (e.g. BCD-packed numerics or different DE 48 layouts).
func DefaultSpec() Spec {
	return Spec{
		2:   {Name: "PAN", Type: Numeric, Length: LLVAR, MaxLen: 19},
		3:   {Name: "ProcessingCode", Type: Numeric, Length: Fixed, MaxLen: 6},
		4:   {Name: "AmountTransaction", Type: Numeric, Length: Fixed, MaxLen: 12},
		7:   {Name: "TransmissionDateTime", Type: Numeric, Length: Fixed, MaxLen: 10},
		11:  {Name: "STAN", Type: Numeric, Length: Fixed, MaxLen: 6},
		12:  {Name: "TimeLocalTransaction", Type: Numeric, Length: Fixed, MaxLen: 6},
		13:  {Name: "DateLocalTransaction", Type: Numeric, Length: Fixed, MaxLen: 4},
		32:  {Name: "AcquiringInstitutionID", Type: Numeric, Length: LLVAR, MaxLen: 11},
		37:  {Name: "RetrievalReferenceNumber", Type: Alpha, Length: Fixed, MaxLen: 12},
		39:  {Name: "ResponseCode", Type: Alpha, Length: Fixed, MaxLen: 2},
		41:  {Name: "CardAcceptorTerminalID", Type: Alpha, Length: Fixed, MaxLen: 8},
		42:  {Name: "CardAcceptorID", Type: Alpha, Length: Fixed, MaxLen: 15},
		43:  {Name: "CardAcceptorNameLocation", Type: Alpha, Length: Fixed, MaxLen: 40},
		48:  {Name: "AdditionalDataPrivate", Type: Alpha, Length: LLLVAR, MaxLen: 999},
		49:  {Name: "CurrencyCodeTransaction", Type: Numeric, Length: Fixed, MaxLen: 3},
		52:  {Name: "PINData", Type: Binary, Length: Fixed, MaxLen: 8},
		55:  {Name: "ICCData", Type: Binary, Length: LLLVAR, MaxLen: 255},
		70:  {Name: "NetworkManagementInformationCode", Type: Numeric, Length: Fixed, MaxLen: 3},
		90:  {Name: "OriginalDataElements", Type: Numeric, Length: Fixed, MaxLen: 42},
		102: {Name: "AccountID1", Type: Alpha, Length: LLVAR, MaxLen: 28},
		103: {Name: "AccountID2", Type: Alpha, Length: LLVAR, MaxLen: 28},
		120: {Name: "RecordData", Type: Alpha, Length: LLLVAR, MaxLen: 999},
		121: {Name: "AuthorizingAgentID", Type: Alpha, Length: LLLVAR, MaxLen: 999},
		122: {Name: "AdditionalRecordData", Type: Alpha, Length: LLLVAR, MaxLen: 999},
		123: {Name: "ReceiptFreeText", Type: Alpha, Length: LLLVAR, MaxLen: 999},
	}
}

// validateSpec performs basic sanity checks on a field spec. It is called
// during marshal/unmarshal so callers get a clear error instead of silent
// mis-encoding.
func validateSpec(de int, fs FieldSpec) error {
	if de < 2 || de > 192 {
		return fmt.Errorf("iso8583: DE %d: field number out of range [2,192]", de)
	}
	if fs.MaxLen < 0 {
		return fmt.Errorf("iso8583: DE %d (%s): negative MaxLen", de, fs.Name)
	}
	switch fs.Length {
	case Fixed:
		if fs.MaxLen == 0 {
			return fmt.Errorf("iso8583: DE %d (%s): fixed field requires MaxLen > 0", de, fs.Name)
		}
	case LLVAR:
		if fs.MaxLen > 99 {
			return fmt.Errorf("iso8583: DE %d (%s): LLVAR MaxLen %d exceeds 99", de, fs.Name, fs.MaxLen)
		}
	case LLLVAR:
		if fs.MaxLen > 9999 {
			return fmt.Errorf("iso8583: DE %d (%s): LLLVAR MaxLen %d exceeds 9999", de, fs.Name, fs.MaxLen)
		}
	default:
		return fmt.Errorf("iso8583: DE %d (%s): unknown length kind %d", de, fs.Name, fs.Length)
	}
	switch fs.Type {
	case Numeric, Alpha, Binary:
		// ok for any length kind
	case BCD:
		if fs.Length != Fixed {
			return fmt.Errorf("iso8583: DE %d (%s): BCD is only supported for fixed-length fields", de, fs.Name)
		}
	default:
		return fmt.Errorf("iso8583: DE %d (%s): unknown field type %d", de, fs.Name, fs.Type)
	}
	return nil
}
