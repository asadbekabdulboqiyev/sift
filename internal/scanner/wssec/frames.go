package wssec

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"
	"unicode/utf8"
)

const (
	opContinuation = 0x0
	opText         = 0x1
	opBinary       = 0x2
	opClose        = 0x8
	opPing         = 0x9
	opPong         = 0xA
)

type frame struct {
	fin     bool
	opcode  byte
	masked  bool
	payload []byte
}

type wsConn struct {
	conn       net.Conn
	maxFrames  int
	framesRead int
	bytesRead  int
}

func newWSConn(conn net.Conn, maxFrames int) *wsConn {
	return &wsConn{conn: conn, maxFrames: maxFrames}
}

func (w *wsConn) readFrame() (frame, error) {
	if w.framesRead >= w.maxFrames {
		return frame{}, fmt.Errorf("wssec: frame limit reached")
	}
	var header [2]byte
	if _, err := io.ReadFull(w.conn, header[:]); err != nil {
		return frame{}, err
	}
	w.framesRead++

	fin := header[0]&0x80 != 0
	rsv := header[0] & 0x70
	opcode := header[0] & 0x0F
	masked := header[1]&0x80 != 0
	payloadLen := int64(header[1] & 0x7F)

	// RSV bits must be 0 (no extensions negotiated)
	if rsv != 0 {
		_ = w.writeClose(1002)
		return frame{}, fmt.Errorf("wssec: protocol error: rsv bits set")
	}

	// control frames rules
	control := opcode >= 0x8
	if control {
		if !fin {
			_ = w.writeClose(1002)
			return frame{}, fmt.Errorf("wssec: protocol error: fragmented control frame")
		}
		if payloadLen > 125 {
			_ = w.writeClose(1002)
			return frame{}, fmt.Errorf("wssec: protocol error: control frame too large")
		}
	}

	// known opcodes only
	switch opcode {
	case opContinuation, opText, opBinary, opClose, opPing, opPong:
	default:
		_ = w.writeClose(1002)
		return frame{}, fmt.Errorf("wssec: protocol error: reserved opcode %d", opcode)
	}

	switch payloadLen {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(w.conn, ext[:]); err != nil {
			return frame{}, err
		}
		payloadLen = int64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(w.conn, ext[:]); err != nil {
			return frame{}, err
		}
		v := binary.BigEndian.Uint64(ext[:])
		// highest bit must be 0
		if v > (1<<63 - 1) {
			_ = w.writeClose(1002)
			return frame{}, fmt.Errorf("wssec: protocol error: invalid payload length")
		}
		payloadLen = int64(v)
	}

	// control frames with >125 already handled; also reject absurd lengths
	if payloadLen < 0 || payloadLen > maxReadBytes {
		_ = w.writeClose(1002)
		return frame{}, fmt.Errorf("wssec: protocol error: payload too large")
	}
	if w.bytesRead+int(payloadLen) > maxReadBytes {
		_ = w.writeClose(1002)
		return frame{}, fmt.Errorf("wssec: protocol error: read limit exceeded")
	}

	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(w.conn, maskKey[:]); err != nil {
			return frame{}, err
		}
	}

	payload := make([]byte, payloadLen)
	if _, err := io.ReadFull(w.conn, payload); err != nil {
		// truncated frame / mid-frame close
		_ = w.writeClose(1002)
		return frame{}, err
	}
	w.bytesRead += int(payloadLen)
	if masked {
		for i := range payload {
			payload[i] ^= maskKey[i%4]
		}
	}

	// Text frames must be valid UTF-8. Close/ping/pong may carry reason/bytes but
	// close reason (after 2-byte code) must be valid UTF-8 if present.
	if opcode == opText {
		if !utf8.Valid(payload) {
			_ = w.writeClose(1002)
			return frame{}, fmt.Errorf("wssec: protocol error: invalid utf-8 text")
		}
	}
	if opcode == opClose && len(payload) > 2 {
		if !utf8.Valid(payload[2:]) {
			_ = w.writeClose(1002)
			return frame{}, fmt.Errorf("wssec: protocol error: invalid utf-8 close reason")
		}
	}

	// Server->client frames MUST NOT be masked (RFC 6455). Treat as protocol error.
	if masked {
		// A hostile/misbehaving server masked its frame; we must not panic.
		_ = w.writeClose(1002)
		return frame{}, fmt.Errorf("wssec: protocol error: masked server frame")
	}

	return frame{fin: fin, opcode: opcode, masked: masked, payload: payload}, nil
}

func (w *wsConn) readMessage(timeout time.Duration) (opcode byte, payload []byte, err error) {
	// Read frames until we get a complete message or a control frame to handle.
	// Bound by maxFrames at readFrame level.
	var (
		msgOpcode byte
		buf       []byte
		gotStart  bool
		deadline  = time.Now().Add(timeout)
	)
	for {
		_ = w.conn.SetReadDeadline(deadline)
		fr, err := w.readFrame()
		if err != nil {
			return 0, nil, err
		}
		switch fr.opcode {
		case opPing:
			// respond with pong (masked) best-effort
			_ = w.writeFrame(opPong, fr.payload)
			continue
		case opPong:
			continue
		case opClose:
			// echo close best-effort
			_ = w.writeClose(1000)
			return opClose, fr.payload, io.EOF
		case opContinuation:
			if !gotStart {
				_ = w.writeClose(1002)
				return 0, nil, fmt.Errorf("wssec: protocol error: unexpected continuation")
			}
			buf = append(buf, fr.payload...)
			if len(buf) > maxReadBytes {
				_ = w.writeClose(1002)
				return 0, nil, fmt.Errorf("wssec: protocol error: message too large")
			}
			if fr.fin {
				if msgOpcode == opText && !utf8.Valid(buf) {
					_ = w.writeClose(1002)
					return 0, nil, fmt.Errorf("wssec: protocol error: invalid utf-8 text")
				}
				return msgOpcode, buf, nil
			}
		case opText, opBinary:
			if gotStart {
				_ = w.writeClose(1002)
				return 0, nil, fmt.Errorf("wssec: protocol error: new message before fin")
			}
			gotStart = true
			msgOpcode = fr.opcode
			buf = append(buf, fr.payload...)
			if len(buf) > maxReadBytes {
				_ = w.writeClose(1002)
				return 0, nil, fmt.Errorf("wssec: protocol error: message too large")
			}
			if fr.fin {
				if msgOpcode == opText && !utf8.Valid(buf) {
					_ = w.writeClose(1002)
					return 0, nil, fmt.Errorf("wssec: protocol error: invalid utf-8 text")
				}
				return msgOpcode, buf, nil
			}
		default:
			_ = w.writeClose(1002)
			return 0, nil, fmt.Errorf("wssec: protocol error: reserved opcode %d", fr.opcode)
		}
	}
}

func (w *wsConn) writeFrame(opcode byte, payload []byte) error {
	return writeClientFrame(w.conn, opcode, payload)
}

func (w *wsConn) writeClose(code uint16) error {
	var payload [2]byte
	binary.BigEndian.PutUint16(payload[:], code)
	return writeClientFrame(w.conn, opClose, payload[:])
}

func (w *wsConn) writeText(s string) error { return w.writeFrame(opText, []byte(s)) }
func (w *wsConn) writePing() error         { return w.writeFrame(opPing, []byte("ping")) }

func writeClientFrame(conn net.Conn, opcode byte, payload []byte) error {
	// Client frames MUST be masked.
	var header []byte
	header = append(header, 0x80|opcode) // FIN + opcode
	maskBit := byte(0x80)
	n := len(payload)
	switch {
	case n <= 125:
		header = append(header, maskBit|byte(n))
	case n <= 65535:
		header = append(header, maskBit|126)
		var ext [2]byte
		binary.BigEndian.PutUint16(ext[:], uint16(n))
		header = append(header, ext[:]...)
	default:
		header = append(header, maskBit|127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		header = append(header, ext[:]...)
	}
	var maskKey [4]byte
	if _, err := rand.Read(maskKey[:]); err != nil {
		return err
	}
	header = append(header, maskKey[:]...)

	masked := make([]byte, n)
	copy(masked, payload)
	for i := 0; i < n; i++ {
		masked[i] ^= maskKey[i%4]
	}

	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(header); err != nil {
		return err
	}
	if n > 0 {
		_, err := conn.Write(masked)
		return err
	}
	return nil
}
