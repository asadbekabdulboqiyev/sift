package iso8583

import (
	"encoding/hex"
	"math/rand"
	"sort"
	"testing"
)

// --- helpers ---

func mustMarshal(t *testing.T, m Message, spec Spec) []byte {
	t.Helper()
	b, err := Marshal(m, spec)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	return b
}

func mustUnmarshal(t *testing.T, raw []byte, spec Spec) Message {
	t.Helper()
	m, err := Unmarshal(raw, spec)
	if err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	return m
}

func assertNoPartial(t *testing.T, raw []byte, spec Spec) {
	t.Helper()
	m, err := Unmarshal(raw, spec)
	if err == nil {
		t.Fatalf("expected error, got nil (message=%+v)", m)
	}
	if m.MTI != "" || m.Fields != nil {
		t.Fatalf("expected zero Message on error, got MTI=%q Fields=%v (err=%v)", m.MTI, m.Fields, err)
	}
}

// --- golden vector ---

// TestGoldenVector0200 verifies a hand-constructed ISO 8583:1987 message.
//
// Message: MTI 0200 (auth request)
//
//	DE 3  (ProcessingCode)          = "000000" (fixed 6, Numeric)
//	DE 4  (AmountTransaction)       = "000000010000" (fixed 12, Numeric)
//	DE 11 (STAN)                    = "123456" (fixed 6, Numeric)
//	DE 41 (CardAcceptorTerminalID)  = "TERMID01" (fixed 8, Alpha)
//	DE 49 (CurrencyCodeTransaction) = "840" (fixed 3, Numeric)
//
// Primary bitmap bits set: 3,4,11,41,49 => no secondary bitmap.
// Bit position for DE n (2..64) is bit (64-n) in a uint64 (bit 63 = DE 1).
func TestGoldenVector0200(t *testing.T) {
	spec := DefaultSpec()
	msg := Message{
		MTI: "0200",
		Fields: map[int][]byte{
			3:  []byte("000000"),
			4:  []byte("000000010000"),
			11: []byte("123456"),
			41: []byte("TERMID01"),
			49: []byte("840"),
		},
	}

	raw := mustMarshal(t, msg, spec)

	// Build expected bytes manually.
	// MTI
	want := []byte("0200")
	// Primary bitmap: bits for DE 3,4,11,41,49
	var primary uint64
	for _, de := range []int{3, 4, 11, 41, 49} {
		primary |= 1 << uint(64-de)
	}
	bitmap := make([]byte, 8)
	for i := 0; i < 8; i++ {
		bitmap[i] = byte(primary >> uint(56-8*i))
	}
	want = append(want, bitmap...)
	// Fields in ascending order: 3,4,11,41,49
	want = append(want, []byte("000000")...)       // DE3
	want = append(want, []byte("000000010000")...) // DE4
	want = append(want, []byte("123456")...)       // DE11
	want = append(want, []byte("TERMID01")...)     // DE41
	want = append(want, []byte("840")...)          // DE49

	if hex.EncodeToString(raw) != hex.EncodeToString(want) {
		t.Fatalf("golden mismatch\n got: %x\nwant: %x", raw, want)
	}

	// Round-trip decode and verify field values.
	dec := mustUnmarshal(t, raw, spec)
	if dec.MTI != "0200" {
		t.Fatalf("MTI: got %q", dec.MTI)
	}
	assertFieldsEqual(t, msg.Fields, dec.Fields)
}

func TestGoldenVectorWithLLVARAndLLLVAR(t *testing.T) {
	// Message with LLVAR (DE2 PAN), fixed, and LLLVAR (DE48) fields.
	spec := DefaultSpec()
	msg := Message{
		MTI: "0110",
		Fields: map[int][]byte{
			2:  []byte("4111111111111111"), // 16 digits, LLVAR
			3:  []byte("000000"),
			39: []byte("00"),
			48: []byte("ABC"), // LLLVAR
		},
	}
	raw := mustMarshal(t, msg, spec)

	// Manual expected encoding.
	want := []byte("0110")
	var primary uint64
	for _, de := range []int{2, 3, 39, 48} {
		primary |= 1 << uint(64-de)
	}
	bitmap := make([]byte, 8)
	for i := 0; i < 8; i++ {
		bitmap[i] = byte(primary >> uint(56-8*i))
	}
	want = append(want, bitmap...)
	// DE2: LLVAR, length 16 (0x10), then digits
	want = append(want, 0x10)
	want = append(want, []byte("4111111111111111")...)
	// DE3: fixed 6
	want = append(want, []byte("000000")...)
	// DE39: fixed 2
	want = append(want, []byte("00")...)
	// DE48: LLLVAR, length 3 (0x00 0x03), then data
	want = append(want, 0x00, 0x03)
	want = append(want, []byte("ABC")...)

	if hex.EncodeToString(raw) != hex.EncodeToString(want) {
		t.Fatalf("golden mismatch\n got: %x\nwant: %x", raw, want)
	}

	dec := mustUnmarshal(t, raw, spec)
	assertFieldsEqual(t, msg.Fields, dec.Fields)
}

func TestSecondaryBitmap(t *testing.T) {
	// DE70 sits in the secondary bitmap range (65..128).
	spec := DefaultSpec()
	msg := Message{
		MTI: "0800",
		Fields: map[int][]byte{
			70: []byte("301"),
		},
	}
	raw := mustMarshal(t, msg, spec)

	// Expect: MTI(4) + primary(8) + secondary(8) + DE70(3) = 23 bytes
	if len(raw) != 4+8+8+3 {
		t.Fatalf("length: got %d want %d", len(raw), 4+8+8+3)
	}
	// Primary bitmap must have bit 1 set.
	if raw[4]&0x80 == 0 {
		t.Fatalf("primary bitmap bit 1 not set: %x", raw[4:12])
	}
	// Secondary bitmap must have bit 70 set (70-64 = 6th bit in secondary => bit 128-70 = 58).
	// Also bit 65 must NOT be set (no tertiary).
	var secondary uint64
	for i := 0; i < 8; i++ {
		secondary = (secondary << 8) | uint64(raw[12+i])
	}
	wantSecondary := uint64(1) << uint(128-70)
	if secondary != wantSecondary {
		t.Fatalf("secondary bitmap: got %016x want %016x", secondary, wantSecondary)
	}

	dec := mustUnmarshal(t, raw, spec)
	assertFieldsEqual(t, msg.Fields, dec.Fields)
}

func TestTertiaryBitmapPresentButEmpty(t *testing.T) {
	// Bit 65 set indicates tertiary bitmap is present, but tertiary bitmap has
	// no data-element bits set. This is structurally odd but unambiguous: the
	// message carries no fields. We accept it (no ambiguous decode) and
	// canonicalize on re-marshal by dropping the empty tertiary/secondary
	// extension.
	spec := DefaultSpec()
	raw := []byte("0200")
	raw = appendU64(raw, uint64(1)<<63) // primary: only bit 1
	raw = appendU64(raw, uint64(1)<<63) // secondary: only bit 65
	raw = appendU64(raw, 0)             // tertiary: no data bits
	dec := mustUnmarshal(t, raw, spec)
	if dec.MTI != "0200" || len(dec.Fields) != 0 {
		t.Fatalf("unexpected decode: %+v", dec)
	}
	// Canonical re-marshal: no fields => only MTI + primary bitmap (bit 1 clear).
	raw2 := mustMarshal(t, dec, spec)
	want := append([]byte("0200"), appendU64(nil, 0)...)
	if string(raw2) != string(want) {
		t.Fatalf("canonical round-trip mismatch: got %x want %x", raw2, want)
	}
}

func TestTertiaryBitmap(t *testing.T) {
	// Use a custom spec that defines DE 150 in the tertiary range.
	spec := DefaultSpec()
	spec[150] = FieldSpec{Name: "TertiaryPrivate", Type: Alpha, Length: LLVAR, MaxLen: 10}

	msg := Message{
		MTI: "0100",
		Fields: map[int][]byte{
			150: []byte("hello"),
		},
	}
	raw := mustMarshal(t, msg, spec)

	// MTI + primary + secondary + tertiary + LLVAR(1+5) = 4+8+8+8+6 = 34
	if len(raw) != 34 {
		t.Fatalf("length: got %d want %d", len(raw), 34)
	}
	// Primary bit 1 set.
	if raw[4]&0x80 == 0 {
		t.Fatalf("primary bit 1 not set")
	}
	// Secondary bit 65 set.
	if raw[12]&0x80 == 0 {
		t.Fatalf("secondary bit 65 not set")
	}
	// Tertiary bit 150 set.
	var tertiary uint64
	for i := 0; i < 8; i++ {
		tertiary = (tertiary << 8) | uint64(raw[20+i])
	}
	wantTertiary := uint64(1) << uint(192-150)
	if tertiary != wantTertiary {
		t.Fatalf("tertiary bitmap: got %016x want %016x", tertiary, wantTertiary)
	}

	dec := mustUnmarshal(t, raw, spec)
	assertFieldsEqual(t, msg.Fields, dec.Fields)
}

func TestBinaryAndBCDFixedFields(t *testing.T) {
	spec := DefaultSpec()
	msg := Message{
		MTI: "0100",
		Fields: map[int][]byte{
			52: {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF}, // Binary fixed 8
		},
	}
	raw := mustMarshal(t, msg, spec)
	dec := mustUnmarshal(t, raw, spec)
	assertFieldsEqual(t, msg.Fields, dec.Fields)

	// BCD fixed field (custom spec).
	bcdSpec := Spec{
		2: {Name: "PAN-BCD", Type: BCD, Length: Fixed, MaxLen: 6},
	}
	bcdMsg := Message{MTI: "0200", Fields: map[int][]byte{2: {0x12, 0x34, 0x56}}}
	raw2 := mustMarshal(t, bcdMsg, bcdSpec)
	dec2 := mustUnmarshal(t, raw2, bcdSpec)
	assertFieldsEqual(t, bcdMsg.Fields, dec2.Fields)
}

// --- round-trip randomized ---

func TestRoundTripRandomized(t *testing.T) {
	rng := rand.New(rand.NewSource(0x8583))
	spec := DefaultSpec()
	// Deterministic set of field subsets.
	allDEs := specDEs(spec)

	for i := 0; i < 200; i++ {
		// Pick a random subset of fields.
		n := 1 + rng.Intn(len(allDEs))
		perm := rng.Perm(len(allDEs))[:n]
		sort.Ints(perm)
		fields := make(map[int][]byte, n)
		for _, idx := range perm {
			de := allDEs[idx]
			fields[de] = randomValue(rng, spec[de])
		}
		msg := Message{MTI: randomMTI(rng), Fields: fields}
		raw, err := Marshal(msg, spec)
		if err != nil {
			t.Fatalf("iter %d marshal: %v (msg=%v)", i, err, msg.MTI)
		}
		dec, err := Unmarshal(raw, spec)
		if err != nil {
			t.Fatalf("iter %d unmarshal: %v (raw=%x)", i, err, raw)
		}
		if dec.MTI != msg.MTI {
			t.Fatalf("iter %d MTI: got %q want %q", i, dec.MTI, msg.MTI)
		}
		assertFieldsEqual(t, msg.Fields, dec.Fields)
	}
}

func specDEs(spec Spec) []int {
	out := make([]int, 0, len(spec))
	for de := range spec {
		out = append(out, de)
	}
	sort.Ints(out)
	return out
}

func randomMTI(rng *rand.Rand) string {
	b := make([]byte, 4)
	for i := range b {
		b[i] = byte('0' + rng.Intn(10))
	}
	return string(b)
}

func randomValue(rng *rand.Rand, fs FieldSpec) []byte {
	length := fs.MaxLen
	if fs.Length != Fixed {
		length = rng.Intn(fs.MaxLen + 1) // 0..MaxLen
	}
	switch fs.Type {
	case Numeric:
		b := make([]byte, length)
		for i := range b {
			b[i] = byte('0' + rng.Intn(10))
		}
		return b
	case Alpha:
		const alphabet = " ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz-_."
		b := make([]byte, length)
		for i := range b {
			b[i] = alphabet[rng.Intn(len(alphabet))]
		}
		return b
	case Binary:
		b := make([]byte, length)
		rng.Read(b)
		return b
	case BCD:
		// Fixed only. Produce valid packed BCD bytes.
		nBytes := (fs.MaxLen + 1) / 2
		b := make([]byte, nBytes)
		for i := range b {
			hi := byte(rng.Intn(10))
			lo := byte(rng.Intn(10))
			// For odd digit count, last low nibble must be 0.
			if fs.MaxLen%2 == 1 && i == nBytes-1 {
				lo = 0
			}
			b[i] = (hi << 4) | lo
		}
		return b
	default:
		return nil
	}
}

func assertFieldsEqual(t *testing.T, want, got map[int][]byte) {
	t.Helper()
	if len(want) != len(got) {
		t.Fatalf("field count: got %d want %d (got=%v want=%v)", len(got), len(want), fieldKeys(got), fieldKeys(want))
	}
	for de, wv := range want {
		gv, ok := got[de]
		if !ok {
			t.Fatalf("missing DE %d", de)
		}
		if string(wv) != string(gv) {
			t.Fatalf("DE %d: got %x want %x", de, gv, wv)
		}
	}
}

func fieldKeys(m map[int][]byte) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}
