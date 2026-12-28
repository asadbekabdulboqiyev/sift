package wssec

// fuzz_test.go - RFC 6455 frames from the server are untrusted. The frame
// decoder must never panic, never allocate past its caps, and must terminate
// on truncated input.

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

// fuzzConn is an in-memory net.Conn: reads come from the fuzz bytes, writes are
// discarded (the scanner may send a close frame on a protocol error), and
// deadlines are no-ops because the reader is finite.
type fuzzConn struct {
	r *bytes.Reader
}

func (c *fuzzConn) Read(p []byte) (int, error)         { return c.r.Read(p) }
func (c *fuzzConn) Write(p []byte) (int, error)        { return len(p), nil }
func (c *fuzzConn) Close() error                       { return nil }
func (c *fuzzConn) LocalAddr() net.Addr                { return fuzzAddr{} }
func (c *fuzzConn) RemoteAddr() net.Addr               { return fuzzAddr{} }
func (c *fuzzConn) SetDeadline(t time.Time) error      { return nil }
func (c *fuzzConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *fuzzConn) SetWriteDeadline(t time.Time) error { return nil }

type fuzzAddr struct{}

func (fuzzAddr) Network() string { return "fuzz" }
func (fuzzAddr) String() string  { return "fuzz" }

// FuzzFrameDecode feeds arbitrary bytes to the frame/message decoder.
func FuzzFrameDecode(f *testing.F) {
	seeds := [][]byte{
		{0x81, 0x02, 'h', 'i'},                            // text "hi"
		{0x81, 0x00},                                      // empty text
		{0x88, 0x02, 0x03, 0xE9},                          // close 1001
		{0x89, 0x7E, 0x00, 0x7E},                          // oversized control frame
		{0x81, 0x7F, 0, 0, 0, 0, 0, 32, 0, 0},             // 2MB declared, truncated
		{0x81, 0x85, 1, 2, 3, 4, 'h', 'e', 'l', 'l', 'o'}, // masked server frame
		{0x83, 0x01, 'x'},                                 // reserved opcode
		{0x01, 0x01, 'x'},                                 // continuation without start
		{0x81, 0x01, 0xff},                                // invalid UTF-8 text
		{0x82, 0x02, 0xff, 0xfe},                          // binary
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<16 {
			t.Skip()
		}
		w := newWSConn(&fuzzConn{r: bytes.NewReader(raw)}, 8)
		op, payload, err := w.readMessage(50 * time.Millisecond)
		if err == nil {
			if len(payload) > maxReadBytes {
				t.Fatalf("payload %d exceeds the read cap", len(payload))
			}
			if op != opText && op != opBinary && op != opPing && op != opPong && op != opClose {
				t.Fatalf("unexpected opcode %d", op)
			}
		}
	})
}

var _ io.Writer = (*fuzzConn)(nil)
