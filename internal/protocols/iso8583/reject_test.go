package iso8583

import (
	"encoding/binary"
	"strings"
	"testing"
)

func TestRejectBadMTI(t *testing.T) {
	spec := DefaultSpec()
	cases := []struct {
		name string
		raw  []byte
	}{
		{"too_short", []byte("020")},
		{"non_digit", append([]byte("A200"), make([]byte, 8)...)},
		{"space", append([]byte("02 0"), make([]byte, 8)...)},
		{"empty", []byte{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertNoPartial(t, tc.raw, spec)
		})
	}
}

func TestRejectMarshalBadMTI(t *testing.T) {
	spec := DefaultSpec()
	_, err := Marshal(Message{MTI: "20A0", Fields: map[int][]byte{}}, spec)
	if err == nil {
		t.Fatal("expected error")
	}
	_, err = Marshal(Message{MTI: "200", Fields: map[int][]byte{}}, spec)
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestRejectTruncated(t *testing.T) {
	spec := DefaultSpec()
	valid := mustMarshal(t, Message{
		MTI: "0200",
		Fields: map[int][]byte{
			3:  []byte("000000"),
			11: []byte("123456"),
		},
	}, spec)

	// Every possible truncation point must fail.
	for i := 0; i < len(valid); i++ {
		assertNoPartial(t, valid[:i], spec)
	}
}

func TestRejectFieldInBitmapButMissingFromSpec(t *testing.T) {
	spec := DefaultSpec()
	// Build a message that sets DE 2 (PAN) which exists, then unmarshal with a
	// spec that lacks DE 2.
	raw := mustMarshal(t, Message{MTI: "0200", Fields: map[int][]byte{2: []byte("4111111111111111")}}, spec)
	delete(spec, 2)
	assertNoPartial(t, raw, spec)
}

func TestRejectFieldNotInSpecOnMarshal(t *testing.T) {
	spec := Spec{} // empty
	_, err := Marshal(Message{MTI: "0200", Fields: map[int][]byte{3: []byte("000000")}}, spec)
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "not defined in spec") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestRejectLengthExceedsMaxLen(t *testing.T) {
	spec := DefaultSpec()
	// DE2 PAN is LLVAR MaxLen 19.
	_, err := Marshal(Message{MTI: "0200", Fields: map[int][]byte{2: []byte("12345678901234567890")}}, spec) // 20 digits
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestRejectFixedFieldWrongLength(t *testing.T) {
	spec := DefaultSpec()
	// DE3 is fixed 6.
	_, err := Marshal(Message{MTI: "0200", Fields: map[int][]byte{3: []byte("00000")}}, spec)
	if err == nil {
		t.Fatal("expected error")
	}
	_, err = Marshal(Message{MTI: "0200", Fields: map[int][]byte{3: []byte("0000000")}}, spec)
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestRejectLLVARLengthPrefixInconsistent(t *testing.T) {
	spec := DefaultSpec()
	// Craft a raw message with DE2 present but LLVAR length prefix says 5 while
	// only 3 bytes follow before end of message.
	raw := []byte("0200")
	// primary bitmap with DE2 set
	var primary uint64
	primary |= 1 << uint(64-2)
	raw = appendU64(raw, primary)
	raw = append(raw, 0x05)             // declares 5 bytes
	raw = append(raw, []byte("123")...) // only 3 bytes

	assertNoPartial(t, raw, spec)
}

func TestRejectLLLVARLengthPrefixInconsistent(t *testing.T) {
	spec := DefaultSpec()
	// DE48 is LLLVAR.
	raw := []byte("0200")
	var primary uint64
	primary |= 1 << uint(64-48)
	raw = appendU64(raw, primary)
	raw = append(raw, 0x00, 0x10)       // declares 16 bytes
	raw = append(raw, []byte("ABC")...) // only 3

	assertNoPartial(t, raw, spec)
}

func TestRejectTrailingBytes(t *testing.T) {
	spec := DefaultSpec()
	valid := mustMarshal(t, Message{
		MTI: "0200",
		Fields: map[int][]byte{
			3: []byte("000000"),
		},
	}, spec)
	withTrailing := append(append([]byte{}, valid...), 0x00)
	assertNoPartial(t, withTrailing, spec)
}

func TestRejectNonDigitNumeric(t *testing.T) {
	spec := DefaultSpec()
	_, err := Marshal(Message{MTI: "0200", Fields: map[int][]byte{3: []byte("00A000")}}, spec)
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestRejectNonASCIIAlpha(t *testing.T) {
	spec := DefaultSpec()
	_, err := Marshal(Message{MTI: "0200", Fields: map[int][]byte{39: {'O', 0x01}}}, spec)
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestRejectBadBCD(t *testing.T) {
	spec := Spec{
		2: {Name: "PAN-BCD", Type: BCD, Length: Fixed, MaxLen: 6},
	}
	// Invalid nibble 0xA.
	_, err := Marshal(Message{MTI: "0200", Fields: map[int][]byte{2: {0x12, 0xA4, 0x56}}}, spec)
	if err == nil {
		t.Fatal("expected error")
	}

	// Odd digit count: last low nibble must be 0.
	specOdd := Spec{
		2: {Name: "PAN-BCD", Type: BCD, Length: Fixed, MaxLen: 5},
	}
	_, err = Marshal(Message{MTI: "0200", Fields: map[int][]byte{2: {0x12, 0x34, 0x56}}}, specOdd)
	if err == nil {
		t.Fatal("expected error for non-zero padding nibble")
	}
	// Valid odd case.
	_, err = Marshal(Message{MTI: "0200", Fields: map[int][]byte{2: {0x12, 0x34, 0x50}}}, specOdd)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestRejectBCDVariableLength(t *testing.T) {
	spec := Spec{
		2: {Name: "X", Type: BCD, Length: LLVAR, MaxLen: 10},
	}
	_, err := Marshal(Message{MTI: "0200", Fields: map[int][]byte{2: {0x12}}}, spec)
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestRejectNilSpec(t *testing.T) {
	_, err := Marshal(Message{MTI: "0200"}, nil)
	if err == nil {
		t.Fatal("expected error")
	}
	assertNoPartial(t, []byte("0200\x00\x00\x00\x00\x00\x00\x00\x00"), nil)
}

func TestRejectUnknownFieldNumber(t *testing.T) {
	spec := DefaultSpec()
	_, err := Marshal(Message{MTI: "0200", Fields: map[int][]byte{1: []byte("x")}}, spec)
	if err == nil {
		t.Fatal("expected error")
	}
	_, err = Marshal(Message{MTI: "0200", Fields: map[int][]byte{193: []byte("x")}}, spec)
	if err == nil {
		t.Fatal("expected error")
	}
}

// --- hostile deterministic inputs ---

func TestHostileInputs(t *testing.T) {
	spec := DefaultSpec()

	// Helper to build a raw message prefix.
	build := func(mti string, primary uint64, tail ...byte) []byte {
		raw := []byte(mti)
		raw = appendU64(raw, primary)
		raw = append(raw, tail...)
		return raw
	}

	cases := []struct {
		name string
		raw  []byte
	}{
		{
			name: "all_0xFF_bitmap",
			raw: func() []byte {
				b := []byte("0200")
				b = append(b, bytesRepeat(0xFF, 8)...)
				// also add secondary/tertiary bitmaps because bit 1 and 65 will be set
				b = append(b, bytesRepeat(0xFF, 8)...)
				b = append(b, bytesRepeat(0xFF, 8)...)
				// no field payloads -> should fail (truncated / missing spec / etc.)
				return b
			}(),
		},
		{
			name: "zero_length_LLVAR",
			raw: func() []byte {
				// DE2 present, LLVAR length = 0. This is structurally allowed by
				// the format but our DefaultSpec says MaxLen 19 (so 0 is within
				// range) and decode will accept 0 bytes. That is not hostile by
				// itself; it's a valid edge. To make it hostile, declare length 0
				// but also set another field bit that requires data with no bytes
				// remaining in a conflicting way: use length 0 then no room for
				// next fixed field.
				// Better hostile case: LLVAR length 0 for a field that requires
				// digits (Numeric) - zero length means empty value; that's actually
				// valid for variable numeric if Min isn't enforced. Our engine
				// allows 0-length variable values. So construct a truly hostile one:
				// LLVAR length 0 but then trailing bytes follow.
				raw := build("0200", 1<<uint(64-2), 0x00) // DE2, len 0
				raw = append(raw, 0xFF)                   // trailing byte
				return raw
			}(),
		},
		{
			name: "zero_length_LLVAR_followed_by_trailing_garbage_detected",
			raw: func() []byte {
				// DE2 length 0, no other fields, but extra byte after.
				raw := build("0200", 1<<uint(64-2), 0x00)
				raw = append(raw, 'X')
				return raw
			}(),
		},
		{
			name: "huge_declared_length_LLVAR",
			raw: func() []byte {
				// DE2 LLVAR length = 99 (max prefix) but MaxLen is 19 and also
				// message is truncated.
				return build("0200", 1<<uint(64-2), 0x63) // 99
			}(),
		},
		{
			name: "huge_declared_length_LLLVAR",
			raw: func() []byte {
				// DE48 LLLVAR length = 9999 but message is truncated.
				return build("0200", 1<<uint(64-48), 0x27, 0x0F) // 9999
			}(),
		},
		{
			name: "declared_length_exceeds_MaxLen_but_within_prefix_range",
			raw: func() []byte {
				// DE2 MaxLen is 19; declare 20 (within LLVAR 0..99 range) but
				// provide 20 bytes. Must be rejected by MaxLen check.
				raw := build("0200", 1<<uint(64-2), 20)
				raw = append(raw, bytesRepeat('1', 20)...)
				return raw
			}(),
		},
		{
			name: "truncated_after_MTI",
			raw:  []byte("0200"),
		},
		{
			name: "truncated_mid_primary_bitmap",
			raw:  []byte("0200\x00\x00\x00"),
		},
		{
			name: "tertiary_bitmap_trick_bit65_set_but_no_tertiary_payload",
			raw: func() []byte {
				// Primary bit 1 set => secondary present. Secondary bit 65 set =>
				// tertiary present. But we omit the tertiary bitmap.
				raw := []byte("0200")
				raw = appendU64(raw, uint64(1)<<63) // primary: only bit 1
				raw = appendU64(raw, uint64(1)<<63) // secondary: only bit 65
				// tertiary missing
				return raw
			}(),
		},
		{
			name: "secondary_bitmap_indicated_but_missing",
			raw: func() []byte {
				raw := []byte("0200")
				raw = appendU64(raw, uint64(1)<<63) // primary: bit 1 set
				// no secondary bitmap bytes
				return raw
			}(),
		},
		{
			name: "tertiary_bitmap_declares_field_not_in_spec",
			raw: func() []byte {
				raw := []byte("0200")
				raw = appendU64(raw, uint64(1)<<63) // primary: bit 1
				raw = appendU64(raw, uint64(1)<<63) // secondary: bit 65
				// tertiary: set bit 130 (first data bit in tertiary range)
				raw = appendU64(raw, uint64(1)<<uint(192-130))
				// no payload for DE 130, and DE 130 not in default spec
				return raw
			}(),
		},
		{
			name: "quaternary_bitmap_bit129_set_unsupported",
			raw: func() []byte {
				raw := []byte("0200")
				raw = appendU64(raw, uint64(1)<<63) // primary: bit 1
				raw = appendU64(raw, uint64(1)<<63) // secondary: bit 65
				raw = appendU64(raw, uint64(1)<<63) // tertiary: bit 129 set (quaternary indicator)
				return raw
			}(),
		},
		{
			name: "LLVAR_length_prefix_0xFF_exceeds_99",
			raw: func() []byte {
				// 0xFF = 255 > 99, must be rejected even before reading payload.
				return build("0200", 1<<uint(64-2), 0xFF)
			}(),
		},
		{
			name: "truncated_inside_fixed_field",
			raw: func() []byte {
				// DE3 is fixed 6 digits. Provide only 2.
				raw := build("0200", 1<<uint(64-3))
				raw = append(raw, []byte("00")...)
				return raw
			}(),
		},
		{
			name: "non_digit_in_numeric_field",
			raw: func() []byte {
				raw := build("0200", 1<<uint(64-3))
				raw = append(raw, []byte("00A000")...) // 6 bytes but 'A'
				return raw
			}(),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertNoPartial(t, tc.raw, spec)
		})
	}
}

func bytesRepeat(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

// Sanity: ensure bitmap-building helper in tests matches encoding.
func TestBitmapBitPositions(t *testing.T) {
	// DE2 should be the second-highest bit of the primary bitmap (bit index 62).
	var primary uint64
	primary |= 1 << uint(64-2)
	raw := appendU64(nil, primary)
	if raw[0] != 0x40 {
		t.Fatalf("DE2 bit position wrong: got %02x want 40", raw[0])
	}
	// DE64 should be the lowest bit.
	primary = 1
	raw = appendU64(nil, primary)
	if raw[7] != 0x01 {
		t.Fatalf("DE64 bit position wrong: got %02x want 01", raw[7])
	}
}

func TestLLLVARLengthEncoding(t *testing.T) {
	spec := DefaultSpec()
	// DE48 LLLVAR MaxLen 999. Build a value of length 300.
	val := bytesRepeat('A', 300)
	raw := mustMarshal(t, Message{MTI: "0200", Fields: map[int][]byte{48: val}}, spec)
	dec := mustUnmarshal(t, raw, spec)
	got := dec.Fields[48]
	if len(got) != 300 {
		t.Fatalf("len: got %d", len(got))
	}
	// Verify the length prefix is 2 bytes big-endian.
	// Layout: MTI(4) + bitmap(8) + LLLVAR prefix(2) + payload(300)
	if len(raw) != 4+8+2+300 {
		t.Fatalf("raw len: got %d", len(raw))
	}
	prefix := binary.BigEndian.Uint16(raw[12:14])
	if prefix != 300 {
		t.Fatalf("prefix: got %d", prefix)
	}
}
