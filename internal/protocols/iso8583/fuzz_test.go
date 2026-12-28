package iso8583

import "testing"

// FuzzUnmarshal exercises the decoder against arbitrary inputs. The invariants:
//   - Unmarshal must never panic.
//   - On error, the returned Message must be zero-valued (no partial state).
//   - On success, re-marshaling and re-unmarshaling must round-trip.
func FuzzUnmarshal(f *testing.F) {
	spec := DefaultSpec()

	// Seed corpus: valid messages.
	seeds := []Message{
		{MTI: "0200", Fields: map[int][]byte{3: []byte("000000"), 11: []byte("123456"), 41: []byte("TERMID01"), 49: []byte("840")}},
		{MTI: "0110", Fields: map[int][]byte{2: []byte("4111111111111111"), 3: []byte("000000"), 39: []byte("00"), 48: []byte("ABC")}},
		{MTI: "0800", Fields: map[int][]byte{70: []byte("301")}},
		{MTI: "0420", Fields: map[int][]byte{3: []byte("000000"), 4: []byte("000000001000"), 11: []byte("654321"), 90: []byte("020012345612345612345600000000000000000000")}},
	}
	for _, m := range seeds {
		b, err := Marshal(m, spec)
		if err == nil {
			f.Add(b)
		}
	}

	// Seed corpus: hostile / edge-case inputs.
	f.Add([]byte{})                                         // empty
	f.Add([]byte("0200"))                                   // truncated after MTI
	f.Add([]byte("A20000000000000000"))                     // bad MTI
	f.Add([]byte("0200\xff\xff\xff\xff\xff\xff\xff\xff"))   // all-FF primary bitmap, truncated
	f.Add(append([]byte("0200"), bytesRepeat(0xFF, 24)...)) // primary+secondary+tertiary all FF, no payload
	f.Add(func() []byte {                                   // secondary indicated but missing
		b := []byte("0200")
		b = appendU64(b, uint64(1)<<63)
		return b
	}())
	f.Add(func() []byte { // tertiary indicated but missing
		b := []byte("0200")
		b = appendU64(b, uint64(1)<<63)
		b = appendU64(b, uint64(1)<<63)
		return b
	}())
	f.Add(func() []byte { // LLVAR huge prefix
		b := []byte("0200")
		b = appendU64(b, 1<<uint(64-2))
		b = append(b, 0xFF)
		return b
	}())
	f.Add(func() []byte { // LLLVAR huge prefix
		b := []byte("0200")
		b = appendU64(b, 1<<uint(64-48))
		b = append(b, 0x27, 0x0F)
		return b
	}())
	f.Add(func() []byte { // valid-looking DE3 but trailing byte
		m := Message{MTI: "0200", Fields: map[int][]byte{3: []byte("000000")}}
		b, _ := Marshal(m, spec)
		return append(b, 0x00)
	}())
	// Malformed bitmap: every bit set but only a handful of payload bytes.
	f.Add(append([]byte("0200"), bytesRepeat(0xFF, 8)...))
	// Truncated length prefix on an LLVAR field.
	f.Add(func() []byte {
		b := []byte("0200")
		b = appendU64(b, 1<<uint(64-2)) // DE2 present
		b = append(b, '9')              // only one length digit
		return b
	}())
	// Invalid BCD nibble in a fixed field.
	f.Add([]byte("0200\x00\x00\x00\x00\x00\x00\x00\x40\xfa\xfa\xfa"))
	// Non-numeric MTI.
	f.Add([]byte("ABCD\x00\x00\x00\x00\x00\x00\x00\x00"))

	f.Fuzz(func(t *testing.T, raw []byte) {
		msg, err := Unmarshal(raw, spec)
		if err != nil {
			// Invariant: no partial message on error.
			if msg.MTI != "" || msg.Fields != nil {
				t.Fatalf("partial message on error: MTI=%q Fields=%v err=%v", msg.MTI, msg.Fields, err)
			}
			return
		}

		// Invariant: successful decode must round-trip.
		out, err := Marshal(msg, spec)
		if err != nil {
			t.Fatalf("Marshal after successful Unmarshal failed: %v (MTI=%q fields=%v)", err, msg.MTI, msg.Fields)
		}
		msg2, err := Unmarshal(out, spec)
		if err != nil {
			t.Fatalf("Unmarshal after re-marshal failed: %v", err)
		}
		if msg2.MTI != msg.MTI {
			t.Fatalf("MTI mismatch: %q vs %q", msg2.MTI, msg.MTI)
		}
		if len(msg2.Fields) != len(msg.Fields) {
			t.Fatalf("field count mismatch: %d vs %d", len(msg2.Fields), len(msg.Fields))
		}
		for de, v := range msg.Fields {
			v2, ok := msg2.Fields[de]
			if !ok {
				t.Fatalf("missing DE %d after round-trip", de)
			}
			if string(v) != string(v2) {
				t.Fatalf("DE %d mismatch after round-trip: %x vs %x", de, v2, v)
			}
		}

		// Invariant: re-marshaled bytes must be stable (canonical encoding).
		out2, err := Marshal(msg2, spec)
		if err != nil {
			t.Fatalf("second Marshal failed: %v", err)
		}
		if string(out) != string(out2) {
			t.Fatalf("non-canonical round-trip: %x vs %x", out, out2)
		}
	})
}
