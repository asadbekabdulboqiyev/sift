package certificate

// pdf_signature.go - a real PKCS#7 / CMS detached signature over a PDF's
// /ByteRange.
//
// The PDF carries a /Type /Sig dictionary with /SubFilter /adbe.pkcs7.detached
// and a fixed-width /Contents placeholder. After the file is serialized the
// byte ranges are patched, a CMS SignedData over SHA-256 of those ranges is
// built, and its DER is hex-encoded into the placeholder.
//
// The signer is a deterministic container identity derived from the sealed
// certificate (the same derivation the X.509 export uses), and its self-signed
// certificate carries the Sift attestation OID. That makes the output
// reproducible and keeps the authoritative issuer signature where it belongs:
// in the ss-cert seal that the CMS certificate also embeds. A PDF reader will
// show the signature as self-signed (not a trusted identity), which is the
// honest reading.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"strconv"
	"strings"
)

var (
	oidSignedData    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidData          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	// RFC 8419: Ed25519 in CMS uses SHA-512 as the digest algorithm.
	oidSHA512  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	oidEd25519 = asn1.ObjectIdentifier{1, 3, 101, 112}
)

// pdfSigHexLen is the fixed /Contents capacity in hex characters (2048 bytes
// of DER), comfortably above the ~700-byte CMS this file produces.
const pdfSigHexLen = 4096

// derWrap writes one DER TLV.
func derWrap(tag byte, content []byte) []byte {
	out := []byte{tag}
	n := len(content)
	switch {
	case n < 0x80:
		out = append(out, byte(n))
	case n <= 0xff:
		out = append(out, 0x81, byte(n))
	case n <= 0xffff:
		out = append(out, 0x82, byte(n>>8), byte(n)) // #nosec G115 -- n <= 0xffff is checked above
	default:
		out = append(out, 0x83, byte(n>>16), byte(n>>8), byte(n)) // #nosec G115 -- n is a slice length
	}
	return append(out, content...)
}

func derConcat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func derSeq(parts ...[]byte) []byte { return derWrap(0x30, derConcat(parts...)) }
func derSet(parts ...[]byte) []byte { return derWrap(0x31, derConcat(parts...)) }

func derOID(oid asn1.ObjectIdentifier) []byte {
	b, _ := asn1.Marshal(oid)
	return b
}

func derInt(i *big.Int) []byte {
	b, _ := asn1.Marshal(i)
	return b
}

func derOctet(b []byte) []byte { return derWrap(0x04, b) }

func sha512AlgID() []byte  { return derSeq(derOID(oidSHA512), []byte{0x05, 0x00}) }
func ed25519AlgID() []byte { return derSeq(derOID(oidEd25519)) }

// pdfSigner derives the deterministic container identity of a certificate.
func pdfSigner(c *Certificate) (ed25519.PrivateKey, *x509.Certificate, error) {
	certPEM, err := ExportX509PEM(c)
	if err != nil {
		return nil, nil, err
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, nil, fmt.Errorf("pdf signature: no PEM certificate")
	}
	xcert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, err
	}
	seed := sha256.Sum256([]byte("sift-x509-attestation/v1\x00" + c.Signature + "\x00" + c.PublicKey))
	return ed25519.NewKeyFromSeed(seed[:]), xcert, nil
}

// buildPKCS7Detached assembles a CMS SignedData (detached, SHA-512 per RFC
// 8419, Ed25519) over the signed ranges.
func buildPKCS7Detached(c *Certificate, msg []byte) ([]byte, error) {
	digest := sha512.Sum512(msg)
	priv, xcert, err := pdfSigner(c)
	if err != nil {
		return nil, err
	}
	ctAttr := derSeq(derOID(oidContentType), derSet(derOID(oidData)))
	mdAttr := derSeq(derOID(oidMessageDigest), derSet(derOctet(digest[:])))
	attrsContent := derConcat(ctAttr, mdAttr)
	signedAttrs := derWrap(0x31, attrsContent) // what is actually signed
	sig := ed25519.Sign(priv, signedAttrs)

	sid := derSeq(xcert.RawIssuer, derInt(xcert.SerialNumber))
	signerInfo := derSeq(
		derInt(big.NewInt(1)),
		sid,
		sha512AlgID(),
		derWrap(0xA0, attrsContent), // [0] IMPLICIT signedAttrs
		ed25519AlgID(),
		derOctet(sig),
	)
	signedData := derSeq(
		derInt(big.NewInt(1)),
		derSet(sha512AlgID()),    // digestAlgorithms
		derSeq(derOID(oidData)),  // encapContentInfo, detached (no eContent)
		derWrap(0xA0, xcert.Raw), // [0] IMPLICIT certificates
		derSet(signerInfo),       // signerInfos
	)
	return derSeq(derOID(oidSignedData), derWrap(0xA0, signedData)), nil
}

// pdfSignatureByteRange finds the /ByteRange and /Contents hex payload of the
// first signature dictionary in data.
func pdfSignatureByteRange(data []byte) (ranges [4]int, contentsStart, contentsEnd int, err error) {
	idx := bytes.Index(data, []byte("/ByteRange"))
	if idx < 0 {
		return ranges, 0, 0, fmt.Errorf("pdf signature: no /ByteRange")
	}
	open := bytes.IndexByte(data[idx:], '[')
	if open < 0 {
		return ranges, 0, 0, fmt.Errorf("pdf signature: malformed /ByteRange")
	}
	closeIdx := bytes.IndexByte(data[idx+open:], ']')
	if closeIdx < 0 {
		return ranges, 0, 0, fmt.Errorf("pdf signature: unterminated /ByteRange")
	}
	fields := strings.Fields(string(data[idx+open+1 : idx+open+closeIdx]))
	if len(fields) != 4 {
		return ranges, 0, 0, fmt.Errorf("pdf signature: /ByteRange has %d numbers", len(fields))
	}
	for i, f := range fields {
		v, perr := strconv.Atoi(f)
		if perr != nil {
			return ranges, 0, 0, fmt.Errorf("pdf signature: bad /ByteRange number %q", f)
		}
		ranges[i] = v
	}
	ci := bytes.Index(data[idx:], []byte("/Contents"))
	if ci < 0 {
		return ranges, 0, 0, fmt.Errorf("pdf signature: no /Contents")
	}
	lt := bytes.IndexByte(data[idx+ci:], '<')
	if lt < 0 {
		return ranges, 0, 0, fmt.Errorf("pdf signature: malformed /Contents")
	}
	contentsStart = idx + ci + lt + 1
	gt := bytes.IndexByte(data[contentsStart:], '>')
	if gt < 0 {
		return ranges, 0, 0, fmt.Errorf("pdf signature: unterminated /Contents")
	}
	contentsEnd = contentsStart + gt
	return ranges, contentsStart, contentsEnd, nil
}

// pdfRangesMessage returns the bytes the signature covers.
func pdfRangesMessage(data []byte, ranges [4]int) ([]byte, error) {
	// The ranges are read from the file, so the bounds check must not do
	// arithmetic that can overflow: ranges[2]+ranges[3] wrapped int and let a
	// crafted /ByteRange through to make() and the slices below, which is a
	// panic, not an error.
	if ranges[0] != 0 || ranges[1] < 0 || ranges[2] < ranges[1] || ranges[3] < 0 ||
		ranges[1] > len(data) || ranges[2] > len(data) || ranges[3] > len(data)-ranges[2] {
		return nil, fmt.Errorf("pdf signature: /ByteRange %v does not describe this file (%d bytes)", ranges, len(data))
	}
	msg := make([]byte, 0, ranges[1]+ranges[3])
	msg = append(msg, data[ranges[0]:ranges[0]+ranges[1]]...)
	msg = append(msg, data[ranges[2]:ranges[2]+ranges[3]]...)
	return msg, nil
}

// ── DER reader for verification ─────────────────────────────────────────

type derElem struct {
	tag     byte
	content []byte
}

// derReader is a minimal, strict DER walker.
type derReader struct{ b []byte }

func (r *derReader) next() (derElem, error) {
	if len(r.b) < 2 {
		return derElem{}, fmt.Errorf("der: truncated")
	}
	tag := r.b[0]
	n := int(r.b[1])
	off := 2
	if n&0x80 != 0 {
		count := n & 0x7f
		if count == 0 || count > 2 || len(r.b) < 2+count {
			return derElem{}, fmt.Errorf("der: unsupported length")
		}
		n = 0
		for i := 0; i < count; i++ {
			n = n<<8 | int(r.b[2+i])
		}
		off = 2 + count
	}
	if n < 0 || off+n > len(r.b) {
		return derElem{}, fmt.Errorf("der: truncated value")
	}
	e := derElem{tag: tag, content: r.b[off : off+n]}
	r.b = r.b[off+n:]
	return e, nil
}

func (r *derReader) sequence() (*derReader, error) {
	e, err := r.next()
	if err != nil {
		return nil, err
	}
	if e.tag != 0x30 {
		return nil, fmt.Errorf("der: expected SEQUENCE, got tag %#x", e.tag)
	}
	return &derReader{b: e.content}, nil
}

// VerifyPDFSignature checks the embedded PKCS#7 /ByteRange signature of a PDF:
// the CMS messageDigest attribute must equal SHA-256 of the signed ranges and
// the Ed25519 signature over the signed attributes must verify with the
// embedded signer certificate.
func VerifyPDFSignature(data []byte) error {
	ranges, contentsStart, contentsEnd, err := pdfSignatureByteRange(data)
	if err != nil {
		return err
	}
	msg, err := pdfRangesMessage(data, ranges)
	if err != nil {
		return err
	}
	hexPayload := strings.TrimSpace(string(data[contentsStart:contentsEnd]))
	if hexPayload == "" {
		return fmt.Errorf("pdf signature: empty /Contents")
	}
	// The placeholder is zero-padded: the DER lives at the front.
	raw, err := hex.DecodeString(hexPayload)
	if err != nil {
		return fmt.Errorf("pdf signature: /Contents is not hex: %w", err)
	}
	// The /Contents field is zero-padded to a fixed capacity: take the DER
	// length from its header instead of trimming zeros (a valid DER may end
	// with a zero byte).
	der := raw
	if len(raw) >= 2 {
		n := int(raw[1])
		off := 2
		if n&0x80 != 0 {
			count := n & 0x7f
			if count >= 1 && count <= 2 && len(raw) >= 2+count {
				n = 0
				for i := 0; i < count; i++ {
					n = n<<8 | int(raw[2+i])
				}
				off = 2 + count
			}
		}
		if off+n <= len(raw) {
			der = raw[:off+n]
		}
	}
	digest := sha512.Sum512(msg)

	outer := &derReader{b: der}
	contentInfo, err := outer.sequence()
	if err != nil {
		return err
	}
	oidElem, err := contentInfo.next()
	if err != nil {
		return err
	}
	if want := derOID(oidSignedData); !bytes.Equal(oidElem.content, want[2:]) {
		return fmt.Errorf("pdf signature: not a CMS SignedData")
	}
	explicit, err := contentInfo.next()
	if err != nil || explicit.tag != 0xA0 {
		return fmt.Errorf("pdf signature: malformed ContentInfo")
	}
	sdReader := &derReader{b: explicit.content}
	sd, err := sdReader.sequence()
	if err != nil {
		return err
	}
	if _, err := sd.next(); err != nil { // version
		return err
	}
	if _, err := sd.next(); err != nil { // digestAlgorithms
		return err
	}
	if _, err := sd.next(); err != nil { // encapContentInfo
		return err
	}
	var certs derElem
	for {
		e, err := sd.next()
		if err != nil {
			return fmt.Errorf("pdf signature: no certificates")
		}
		if e.tag == 0xA0 {
			certs = e
			continue
		}
		if e.tag == 0x31 { // signerInfos
			return verifySignerInfo(e.content, certs.content, digest)
		}
	}
}

func verifySignerInfo(signerInfos, certsContent []byte, digest [64]byte) error {
	siSet := &derReader{b: signerInfos}
	siElem, err := siSet.next()
	if err != nil {
		return err
	}
	if siElem.tag != 0x30 {
		return fmt.Errorf("pdf signature: SignerInfo is not a SEQUENCE")
	}
	si := &derReader{b: siElem.content}
	if _, err := si.next(); err != nil { // version
		return err
	}
	if _, err := si.next(); err != nil { // sid
		return err
	}
	if _, err := si.next(); err != nil { // digestAlgorithm
		return err
	}
	attrs, err := si.next()
	if err != nil || attrs.tag != 0xA0 {
		return fmt.Errorf("pdf signature: no signed attributes")
	}
	if _, err := si.next(); err != nil { // signatureAlgorithm
		return err
	}
	sigElem, err := si.next()
	if err != nil || sigElem.tag != 0x04 {
		return fmt.Errorf("pdf signature: no signature value")
	}
	signedAttrs := derWrap(0x31, attrs.content)

	// messageDigest attribute
	attrSet := &derReader{b: attrs.content}
	found := false
	for {
		attr, err := attrSet.next()
		if err != nil {
			break
		}
		ar := &derReader{b: attr.content}
		oid, err := ar.next()
		if err != nil {
			return err
		}
		values, err := ar.next()
		if err != nil {
			return err
		}
		if bytes.Equal(oid.content, derOID(oidMessageDigest)[2:]) {
			vs := &derReader{b: values.content}
			v, err := vs.next()
			if err != nil || v.tag != 0x04 {
				return fmt.Errorf("pdf signature: malformed messageDigest")
			}
			want := digest[:]
			if !bytes.Equal(v.content, want) {
				return fmt.Errorf("pdf signature: messageDigest does not match the signed ranges")
			}
			found = true
		}
	}
	if !found {
		return fmt.Errorf("pdf signature: no messageDigest attribute")
	}

	// First certificate in [0] IMPLICIT certificates.
	certReader := &derReader{b: certsContent}
	certElem, err := certReader.next()
	if err != nil || certElem.tag != 0x30 {
		return fmt.Errorf("pdf signature: no signer certificate")
	}
	// Re-wrap as a DER certificate (the element content is the TBSCertificate +
	// signature, so the full TLV is the original bytes).
	full := derWrap(0x30, certElem.content)
	xcert, err := x509.ParseCertificate(full)
	if err != nil {
		return fmt.Errorf("pdf signature: parse signer certificate: %w", err)
	}
	pub, ok := xcert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return fmt.Errorf("pdf signature: signer key is not Ed25519")
	}
	if !ed25519.Verify(pub, signedAttrs, sigElem.content) {
		return fmt.Errorf("pdf signature: Ed25519 signature does not verify")
	}
	return nil
}
