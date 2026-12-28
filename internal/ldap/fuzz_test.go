package ldap

// fuzz_test.go - BER is attacker-controlled: a directory server (or anything
// impersonating one) answers with arbitrary bytes. The TLV parser must never
// panic and must consume bounded input.

import (
	"bufio"
	"bytes"
	"testing"
)

// FuzzBER feeds arbitrary bytes to the BER TLV parser.
func FuzzBER(f *testing.F) {
	seeds := [][]byte{
		{},
		{0x30, 0x00},                         // empty sequence
		{0x02, 0x01, 0x05},                   // integer 5
		{0x04, 0x03, 'a', 'b', 'c'},          // octet string
		{0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF}, // huge length, no payload
		{0x30, 0x80, 0x00, 0x00},             // indefinite length
		{0x30, 0x02, 0x02, 0x09},             // length longer than payload
		{0x02},                               // truncated tag
		{0x02, 0x80},                         // truncated long-form length
		{0x0A, 0x01, 0x00},                   // enumerated
		{0xFF, 0xFF, 0xFF, 0xFF},
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<16 {
			t.Skip()
		}
		elems, err := parseTLVs(raw)
		if err == nil {
			total := 0
			for _, e := range elems {
				total += len(e.Val)
			}
			if total > len(raw) {
				t.Fatalf("parsed values (%d bytes) exceed the input (%d)", total, len(raw))
			}
		}
		// readTLV on a stream: bounded number of reads, never a panic.
		br := bufio.NewReader(bytes.NewReader(raw))
		for i := 0; i < 64; i++ {
			if _, err := readTLV(br); err != nil {
				break
			}
		}
	})
}
