package ldap

// ber.go — the BER primitives LDAP needs (a strict subset of ASN.1 BER):
// definite lengths only, short or long form, depth and size bounded.

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Universal tags.
const (
	tagBoolean     = 0x01
	tagInteger     = 0x02
	tagOctetString = 0x04
	tagNull        = 0x05
	tagEnumerated  = 0x0A
	tagSequence    = 0x30
	tagSet         = 0x31
)

// Application tags (constructed unless noted).
const (
	appBindRequest      = 0x60
	appBindResponse     = 0x61
	appUnbindRequest    = 0x42 // primitive
	appSearchRequest    = 0x63
	appSearchEntry      = 0x64
	appSearchDone       = 0x65
	appExtendedRequest  = 0x77
	appExtendedResponse = 0x78
)

// element is one decoded TLV.
type element struct {
	Tag byte
	Val []byte
}

// encLen encodes a definite BER length.
func encLen(n int) []byte {
	if n < 0x80 {
		// #nosec G115 -- n < 0x80 is checked above.
		return []byte{byte(n)}
	}
	var tmp [8]byte
	binary.BigEndian.PutUint64(tmp[:], uint64(n))
	i := 0
	for i < 8 && tmp[i] == 0 {
		i++
	}
	out := make([]byte, 0, 1+8-i)
	out = append(out, byte(0x80|(8-i))) // #nosec G115 -- 8-i is at most 8 and fits in a byte
	return append(out, tmp[i:]...)
}

// tlv encodes one element.
func tlv(tag byte, val []byte) []byte {
	out := make([]byte, 0, 1+len(val)+4)
	out = append(out, tag)
	out = append(out, encLen(len(val))...)
	return append(out, val...)
}

// berInt encodes an INTEGER/ENUMERATED value.
func berInt(tag byte, n int) []byte {
	if n < 0 {
		return tlv(tag, []byte{0xff})
	}
	var v []byte
	for x := uint64(n); ; x >>= 8 {
		v = append([]byte{byte(x)}, v...)
		if x < 0x100 {
			break
		}
	}
	if v[0]&0x80 != 0 {
		v = append([]byte{0}, v...)
	}
	return tlv(tag, v)
}

// berString encodes an OCTET STRING.
func berString(tag byte, s string) []byte { return tlv(tag, []byte(s)) }

// berBool encodes a BOOLEAN.
func berBool(tag byte, b bool) []byte {
	if b {
		return tlv(tag, []byte{0xff})
	}
	return tlv(tag, []byte{0x00})
}

// parseTLVs decodes the top-level elements of b.
func parseTLVs(b []byte) ([]element, error) {
	var out []element
	for len(b) > 0 {
		if len(b) < 2 {
			return nil, errors.New("ldap: truncated BER element")
		}
		tag := b[0]
		l := int(b[1])
		b = b[2:]
		if l&0x80 != 0 {
			n := l & 0x7f
			if n == 0 || n > 4 || len(b) < n {
				return nil, errors.New("ldap: unsupported or truncated BER length")
			}
			l = 0
			for i := 0; i < n; i++ {
				l = l<<8 | int(b[i])
			}
			b = b[n:]
		}
		if l < 0 || l > len(b) {
			return nil, errors.New("ldap: BER value exceeds message")
		}
		out = append(out, element{Tag: tag, Val: b[:l]})
		b = b[l:]
	}
	return out, nil
}

// readTLV reads one element from r, bounded by maxMessage.
func readTLV(r *bufio.Reader) (element, error) {
	tag, err := r.ReadByte()
	if err != nil {
		return element{}, err
	}
	first, err := r.ReadByte()
	if err != nil {
		return element{}, err
	}
	length := int(first)
	if first&0x80 != 0 {
		n := int(first & 0x7f)
		if n == 0 || n > 4 {
			return element{}, errors.New("ldap: unsupported BER length form")
		}
		var lenBytes [4]byte
		buf := lenBytes[4-n:]
		if _, err := io.ReadFull(r, buf); err != nil {
			return element{}, err
		}
		length = 0
		for _, b := range buf {
			length = length<<8 | int(b)
		}
	}
	if length < 0 || length > maxMessage {
		return element{}, fmt.Errorf("ldap: message length %d exceeds limit", length)
	}
	val := make([]byte, length)
	if _, err := io.ReadFull(r, val); err != nil {
		return element{}, err
	}
	return element{Tag: tag, Val: val}, nil
}

// asInt decodes an INTEGER/ENUMERATED element.
func asInt(e element) (int, error) {
	if e.Tag != tagInteger && e.Tag != tagEnumerated {
		return 0, fmt.Errorf("ldap: expected integer, got tag %#x", e.Tag)
	}
	if len(e.Val) == 0 || len(e.Val) > 4 {
		return 0, errors.New("ldap: bad integer length")
	}
	n := 0
	for _, b := range e.Val {
		n = n<<8 | int(b)
	}
	return n, nil
}

func newBufReader(r io.Reader) *bufio.Reader { return bufio.NewReader(r) }
