// Package bankdlp detects unmasked payment-card and national-PII data in HTTP
// responses: PANs validated with the Luhn checksum, exposed CVV/track data,
// Uzbek PINFL (JShShIR) identifiers and IBAN account numbers.
//
// # Why a separate package
//
// A bank certificate must be able to say "this response leaked cardholder
// data" without storing that data itself. Scan reports matches with byte
// offsets and a masked display form; Redact rewrites the input so every
// detected value is replaced before anything is written to a report, a log or
// an audit entry. The raw digits live only in the caller's in-memory buffer.
//
// # What counts as a finding
//
// A PAN is reported only when the digit run is Luhn-valid AND carries a known
// issuer prefix (Visa 4, Mastercard 51-55/2221-2720, Uzcard 8600, Humo 9860),
// or when a card-context label ("card", "pan", "cvv") sits next to a
// Luhn-valid run. That two-part rule is what keeps a Luhn-valid order number
// or timestamp out of the report. Already-masked numbers ("8600 **** ****
// 1234", "4xxx-xxxx-xxxx-1234") are never candidates: the masked characters
// break the digit run, and a run with fewer than 13 digits is not a PAN.
package bankdlp

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"
	"time"
)

// Kind is the class of leaked data.
type Kind string

// The detection classes Scan reports.
const (
	KindPAN   Kind = "pan"   // payment card primary account number
	KindCVV   Kind = "cvv"   // card verification value/code
	KindTrack Kind = "track" // magnetic-stripe track data
	KindPINFL Kind = "pinfl" // Uzbek national identifier (JShShIR)
	KindIBAN  Kind = "iban"  // bank account (IBAN)
)

// Compliance references attached to each finding class. They mirror the
// names used by the ss-cert/v6 institutional matrix.
const (
	RefPCI34 = "PCI-DSS v4.0 Req 3.4"
	RefPCI32 = "PCI-DSS v4.0 Req 3.2"
	RefORQ   = "O'RQ-547"
)

// Match is one detected value. Value is the raw match and is deliberately
// excluded from JSON: a serialized report must never carry cardholder data.
type Match struct {
	Kind       Kind     `json:"kind"`
	Brand      string   `json:"brand,omitempty"`
	Start      int      `json:"start"`
	End        int      `json:"end"`
	Value      string   `json:"-"`
	Masked     string   `json:"masked"`
	Redacted   string   `json:"redacted"`
	Compliance []string `json:"compliance"`
}

// Report is the result of one scan.
type Report struct {
	Matches []Match      `json:"matches"`
	ByKind  map[Kind]int `json:"by_kind"`
}

// Empty reports whether nothing was found.
func (r Report) Empty() bool { return len(r.Matches) == 0 }

// Has reports whether a kind was detected.
func (r Report) Has(k Kind) bool { return r.ByKind[k] > 0 }

// Kinds returns the detected kinds in a stable order.
func (r Report) Kinds() []Kind {
	out := make([]Kind, 0, len(r.ByKind))
	for k := range r.ByKind {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// MaxScanBytes bounds how much of a response the caller should feed in: DLP
// inspects the head of a response, not megabytes of binary. The scanner itself
// has no limit, but every caller in Sift uses this cap.
const MaxScanBytes = 1 << 20 // 1 MiB

// cardPrefixes lists the issuer ranges Sift recognizes. A Luhn-valid run that
// matches none of them is only reported with a card-context label.
var cardPrefixes = []struct {
	prefix string
	brand  string
	digits int
}{
	{"4", "visa", 1},
	{"51", "mastercard", 2}, {"52", "mastercard", 2}, {"53", "mastercard", 2},
	{"54", "mastercard", 2}, {"55", "mastercard", 2},
	{"2221", "mastercard", 4}, {"2222", "mastercard", 4}, {"2223", "mastercard", 4},
	{"2224", "mastercard", 4}, {"2225", "mastercard", 4}, {"2226", "mastercard", 4},
	{"2227", "mastercard", 4}, {"2228", "mastercard", 4}, {"2229", "mastercard", 4},
	{"223", "mastercard", 3}, {"224", "mastercard", 3}, {"225", "mastercard", 3},
	{"226", "mastercard", 3}, {"227", "mastercard", 3}, {"228", "mastercard", 3},
	{"229", "mastercard", 3}, {"23", "mastercard", 2}, {"24", "mastercard", 2},
	{"25", "mastercard", 2}, {"26", "mastercard", 2}, {"270", "mastercard", 3},
	{"271", "mastercard", 3}, {"2720", "mastercard", 4},
	{"8600", "uzcard", 4},
	{"9860", "humo", 4},
}

// hasPrefixBytes reports whether digits starts with prefix without allocating.
func hasPrefixBytes(digits []byte, prefix string) bool {
	if len(digits) < len(prefix) {
		return false
	}
	for i := 0; i < len(prefix); i++ {
		if digits[i] != prefix[i] {
			return false
		}
	}
	return true
}

// cardBrand returns the brand of a digit string, or "".
func cardBrand(digits []byte) string {
	for _, c := range cardPrefixes {
		if hasPrefixBytes(digits, c.prefix) {
			return c.brand
		}
	}
	return ""
}

// luhnBytes reports whether a digit string passes the Luhn mod-10 checksum.
func luhnBytes(digits []byte) bool {
	sum := 0
	double := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if d < 0 || d > 9 {
			return false
		}
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return len(digits) > 0 && sum%10 == 0
}

// isDigit reports whether b is an ASCII digit.
func isDigit(b byte) bool { return b >= '0' && b <= '9' }

// separator reports whether b may sit inside a printed card number.
func separator(b byte) bool { return b == ' ' || b == '-' }

// isAlnum reports whether b is an ASCII letter or digit.
func isAlnum(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
}

// isWordByte reports whether b can be part of an identifier token.
func isWordByte(b byte) bool { return isAlnum(b) || b == '_' }

// lowerASCII folds one ASCII letter; non-ASCII bytes (a Cyrillic label is
// matched in its lowercase UTF-8 form) pass through unchanged.
func lowerASCII(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

// windowHasLabel reports whether label appears in data[start:end] as a whole
// token, ASCII-case-insensitively. Underscores and dashes are separators, so
// "trace_id" exposes "trace" and "id". It inspects the bytes in place: no
// lowercased window string is ever built.
func windowHasLabel(data []byte, start, end int, label string) bool {
	n := len(label)
	if n == 0 || end-start < n {
		return false
	}
	for i := start; i+n <= end; i++ {
		match := true
		for j := 0; j < n; j++ {
			if lowerASCII(data[i+j]) != label[j] {
				match = false
				break
			}
		}
		if !match {
			continue
		}
		before, after := byte(' '), byte(' ')
		if i > 0 {
			before = data[i-1]
		}
		if i+n < len(data) {
			after = data[i+n]
		}
		if !isAlnum(before) && !isAlnum(after) {
			return true
		}
	}
	return false
}

// windowHasAnyLabel is windowHasLabel over a label list.
func windowHasAnyLabel(data []byte, start, end int, labels []string) bool {
	for _, label := range labels {
		if windowHasLabel(data, start, end, label) {
			return true
		}
	}
	return false
}

// cardContextLabels are the field labels that make a Luhn-valid run a card
// number even when its BIN is unknown.
var cardContextLabels = []string{
	"card", "card_number", "cardnumber", "pan", "credit card", "debit card",
	"payment card", "cvv", "cvc", "номер карты", "карта", "счет", "счёт",
}

// identifierLabels mark a value as an identifier, not a card: a Luhn-valid
// run next to one of them (and with no card label) is not reported.
var identifierLabels = []string{
	"trace", "traceid", "span", "spanid", "request", "requestid",
	"correlation", "correlationid", "timestamp", "epoch", "nonce",
	"order", "orderid", "invoice", "invoiceid", "txn", "txnid",
	"transaction", "transactionid", "uuid", "guid", "session", "sessionid",
	"job", "jobid", "batch", "batchid", "sequence", "shipment", "tracking",
	"ticket", "ticketid", "id", "counter", "count", "seq",
}

// contextLabel reports whether a card-context word appears in the window
// before off.
func contextLabel(data []byte, off int) bool {
	start := off - 48
	if start < 0 {
		start = 0
	}
	return windowHasAnyLabel(data, start, off, cardContextLabels)
}

// identifierContext reports whether an identifier-style label sits before off.
func identifierContext(data []byte, off int) bool {
	start := off - 48
	if start < 0 {
		start = 0
	}
	return windowHasAnyLabel(data, start, off, identifierLabels)
}

// maxPANLen is the longest card number (Visa 19).
const maxPANLen = 19

// digitRunInto reads a card-shaped digit run starting at i into dst (which
// must hold at least maxPANLen bytes) and returns the digit count, the end
// offset (exclusive) and whether it is a standalone 13-19 digit token. It
// never allocates: the caller's stack array holds the digits, so a run that
// fails Luhn costs nothing.
func digitRunInto(data []byte, i int, dst []byte) (n, end int, ok bool) {
	j := i
	lastWasDigit := false
	for j < len(data) {
		c := data[j]
		if isDigit(c) {
			if n < len(dst) {
				dst[n] = c
			}
			n++
			lastWasDigit = true
			j++
			continue
		}
		if separator(c) && lastWasDigit {
			// Look ahead: a separator only belongs to the run when a digit
			// follows it.
			k := j
			for k < len(data) && separator(data[k]) {
				k++
			}
			if k < len(data) && isDigit(data[k]) {
				j = k
				continue
			}
		}
		break
	}
	if n < 13 || n > maxPANLen || n > len(dst) {
		return 0, i, false
	}
	// A run glued to another digit group (e.g. a 20-digit id) is not a card.
	if j < len(data) && isDigit(data[j]) {
		return 0, i, false
	}
	return n, j, true
}

// brandLengthOK reports whether a digit count is a length its issuer brand
// actually uses. A 16-digit timestamp that happens to start with 4 is Luhn- and
// prefix-plausible, but a Visa number is 13, 16 or 19 digits and the Uzbek
// schemes are exactly 16 - length is part of the BIN check.
func brandLengthOK(brand string, n int) bool {
	switch brand {
	case "visa":
		return n == 13 || n == 16 || n == 19
	case "mastercard":
		return n == 16
	case "uzcard", "humo":
		return n == 16
	}
	return false
}

// isHexByte reports whether b can appear in a UUID/hex token.
func isHexByte(b byte) bool {
	return isDigit(b) || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

// insideUUID reports whether data[start:end] is a fragment of a longer
// UUID/hex token: a UUID fragment can be Luhn-valid and brand-prefixed, but it
// is an identifier, never a card. A real card run ("4111-1111-1111-1111") is
// all digits, so the presence of hex letters is what separates the two.
func insideUUID(data []byte, start, end int) bool {
	l := start
	for l > 0 && (isHexByte(data[l-1]) || data[l-1] == '-') && start-l < 40 {
		l--
	}
	r := end
	for r < len(data) && (isHexByte(data[r]) || data[r] == '-') && r-end < 40 {
		r++
	}
	tok := string(data[l:r])
	if len(tok) < 16 || len(tok) > 40 || strings.Count(tok, "-") < 2 {
		return false
	}
	for _, c := range tok {
		if (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			return true
		}
	}
	return false
}

// standaloneToken reports whether data[start:end] is delimited by
// non-alphanumeric bytes: a card number is a token, not a slice of a hex id.
func standaloneToken(data []byte, start, end int) bool {
	if start > 0 && isWordByte(data[start-1]) {
		return false
	}
	if end < len(data) && isWordByte(data[end]) {
		return false
	}
	return true
}

// scanPAN detects Luhn-valid card numbers with a known brand, or with a card
// label next to them. The digit buffer is a stack array: the scanner allocates
// only when a real match is recorded.
func scanPAN(data []byte) []Match {
	var out []Match
	var scratch [maxPANLen]byte
	for i := 0; i < len(data); i++ {
		if !isDigit(data[i]) {
			continue
		}
		// Do not start inside a longer digit sequence.
		if i > 0 && (isDigit(data[i-1]) || data[i-1] == '-') {
			continue
		}
		n, end, ok := digitRunInto(data, i, scratch[:])
		if !ok {
			continue
		}
		digits := scratch[:n]
		if !luhnBytes(digits) {
			continue
		}
		if !standaloneToken(data, i, end) || insideUUID(data, i, end) {
			continue
		}
		brand := cardBrand(digits)
		if brand != "" && !brandLengthOK(brand, n) {
			brand = ""
		}
		labeled := contextLabel(data, i)
		if brand == "" && !labeled {
			continue
		}
		// An identifier label ("trace_id", "order", ...) with no card label
		// means the run is an id that happens to pass Luhn.
		if !labeled && identifierContext(data, i) {
			continue
		}
		comp := []string{RefPCI34}
		if brand == "uzcard" || brand == "humo" {
			comp = append(comp, RefORQ)
		}
		masked := maskPAN(digits)
		out = append(out, Match{
			Kind:       KindPAN,
			Brand:      brand,
			Start:      i,
			End:        end,
			Value:      string(data[i:end]),
			Masked:     masked,
			Redacted:   masked,
			Compliance: comp,
		})
		i = end - 1
	}
	return out
}

// maskPAN is the PCI display form: the first four digits (the issuer prefix)
// and the last four, everything between replaced. It only runs on a match.
func maskPAN(digits []byte) string {
	n := len(digits)
	if n <= 8 {
		return strings.Repeat("*", n)
	}
	var b strings.Builder
	b.Grow(n + n/4)
	b.Write(digits[:4])
	middle := n - 8
	for middle > 0 {
		b.WriteByte(' ')
		group := 4
		if middle < group {
			group = middle
		}
		for k := 0; k < group; k++ {
			b.WriteByte('*')
		}
		middle -= group
	}
	b.WriteByte(' ')
	b.Write(digits[n-4:])
	return b.String()
}

// foldTable maps every byte to its ASCII-lowercase form.
var foldTable = func() [256]byte {
	var t [256]byte
	for i := range t {
		t[i] = byte(i)
		if t[i] >= 'A' && t[i] <= 'Z' {
			t[i] += 'a' - 'A'
		}
	}
	return t
}()

// indexFoldASCII finds needle (lowercase ASCII) in data, ASCII-case-
// insensitively and without building a lowercased copy.
//
// It anchors on the needle's numerically largest byte (the rarest in ordinary
// text), locates candidates with the SIMD-optimized bytes.IndexByte in both
// cases, and only verifies the full needle at those positions. A naive
// byte-by-byte fold was 25% of the scan's CPU.
func indexFoldASCII(data []byte, needle string) int {
	n := len(needle)
	if n == 0 || len(data) < n {
		return -1
	}
	anchor := 0
	for i := 1; i < n; i++ {
		if needle[i] > needle[anchor] {
			anchor = i
		}
	}
	lo := needle[anchor]
	hi := lo
	if lo >= 'a' && lo <= 'z' {
		hi = lo - ('a' - 'A')
	}
	for off := 0; off+n-anchor <= len(data); {
		rel := -1
		if idx := bytes.IndexByte(data[off:], lo); idx >= 0 {
			rel = idx
		}
		if hi != lo {
			if idx := bytes.IndexByte(data[off:], hi); idx >= 0 && (rel < 0 || idx < rel) {
				rel = idx
			}
		}
		if rel < 0 {
			return -1
		}
		pos := off + rel
		if startPos := pos - anchor; startPos >= 0 {
			match := true
			for j := 0; j < n; j++ {
				if foldTable[data[startPos+j]] != needle[j] {
					match = false
					break
				}
			}
			if match {
				return startPos
			}
		}
		off = pos + 1
	}
	return -1
}

// scanContextValues finds labeled CVV and track-data leaks. It inspects the
// bytes in place; no lowercased copy of the body is made.
func scanContextValues(data []byte) []Match {
	var out []Match
	for _, key := range []string{`"cvv"`, `"cvc"`, `"cvv2"`, `"cvc2"`, `"security_code"`, `"card_verification"`, "cvv:", "cvc:"} {
		for off := 0; ; {
			k := indexFoldASCII(data[off:], key)
			if k < 0 {
				break
			}
			k += off
			// Find the value after the key: digits only, 3-4 of them.
			j := k + len(key)
			for j < len(data) && (data[j] == ' ' || data[j] == '=' || data[j] == ':' || data[j] == '"' || data[j] == '\'') {
				j++
			}
			start := j
			for j < len(data) && isDigit(data[j]) && j-start < 4 {
				j++
			}
			n := j - start
			if (n == 3 || n == 4) && (j >= len(data) || !isDigit(data[j])) {
				out = append(out, Match{
					Kind:       KindCVV,
					Start:      start,
					End:        j,
					Value:      string(data[start:j]),
					Masked:     strings.Repeat("*", n),
					Redacted:   "[CVV REDACTED]",
					Compliance: []string{RefPCI32, RefPCI34},
				})
			}
			off = k + len(key)
		}
	}
	// Track data: %B<pan>^...^ or ;<pan>=<exp><service><discretionary>?
	for i := 0; i < len(data); i++ {
		if data[i] != '%' && data[i] != ';' {
			continue
		}
		if i+2 >= len(data) || (data[i+1] != 'B' && !isDigit(data[i+1])) {
			continue
		}
		j := i + 1
		for j < len(data) && data[j] != '\n' && data[j] != '\r' && data[j] != '"' && j-i < 128 {
			j++
		}
		if bytes.ContainsAny(data[i:j], "^=") {
			out = append(out, Match{
				Kind:       KindTrack,
				Start:      i,
				End:        j,
				Value:      string(data[i:j]),
				Masked:     "[track data]",
				Redacted:   "[TRACK DATA REDACTED]",
				Compliance: []string{RefPCI34},
			})
			i = j - 1
		}
	}
	return out
}

// pinflContext reports whether a PINFL label sits near off.
func pinflContext(data []byte, off int) bool {
	start := off - 32
	if start < 0 {
		start = 0
	}
	return windowHasAnyLabel(data, start, off, []string{"pinfl", "jshshir", "жшшир", "пинфл", "passport", "inn", "tin"})
}

// validPINFLDate checks that the DDMMYY digits of a PINFL (positions 1..7) are
// a real calendar date. The century comes from the leading gender/century
// digit when the caller knows it; year is accepted in either century here and
// the caller's prefix rule narrows it.
func validPINFLDate(s []byte) bool {
	if len(s) < 7 {
		return false
	}
	for k := 1; k < 7; k++ {
		if !isDigit(s[k]) {
			return false
		}
	}
	day := int(s[1]-'0')*10 + int(s[2]-'0')
	month := int(s[3]-'0')*10 + int(s[4]-'0')
	yy := int(s[5]-'0')*10 + int(s[6]-'0')
	if day < 1 || day > 31 || month < 1 || month > 12 {
		return false
	}
	for _, century := range []int{1900, 2000} {
		year := century + yy
		t := time.Date(year, time.Month(month), day, 0, 0, 0, 0, time.UTC)
		// time.Date normalizes an impossible date (Feb 30 -> Mar 2); a match
		// means the date was real.
		if t.Year() == year && int(t.Month()) == month && t.Day() == day {
			return true
		}
	}
	return false
}

// scanPINFL detects 14-digit Uzbek PINFL values: labeled ones always, unlabeled
// ones only when the century/gender digit and the embedded birth date are
// plausible (that structure is what keeps a random 14-digit counter out).
//
// The leading digit encodes gender and century: 3/4 for the 20th century,
// 5/6 for the 21st. Unlabeled runs are limited to those four digits; a run
// starting 1/2 is only reported when a PINFL field label names it.
func scanPINFL(data []byte) []Match {
	var out []Match
	for i := 0; i+14 <= len(data); i++ {
		if !isDigit(data[i]) {
			continue
		}
		if i > 0 && isDigit(data[i-1]) {
			continue
		}
		j := i
		digits := 0
		for j < len(data) && isDigit(data[j]) {
			digits++
			j++
		}
		if digits != 14 {
			i = j - 1
			continue
		}
		first := data[i]
		plausible := (first == '3' || first == '4' || first == '5' || first == '6') && validPINFLDate(data[i:j])
		labeled := pinflContext(data, i)
		if !labeled && (!plausible || identifierContext(data, i)) {
			i = j - 1
			continue
		}
		v := string(data[i:j])
		out = append(out, Match{
			Kind:       KindPINFL,
			Start:      i,
			End:        j,
			Value:      v,
			Masked:     strings.Repeat("*", 10) + v[10:],
			Redacted:   "[PINFL REDACTED]",
			Compliance: []string{RefORQ},
		})
		i = j - 1
	}
	return out
}

// ibanMod97 validates the ISO 13616 check digits in place (no rearranged copy).
func ibanMod97(s []byte) bool {
	if len(s) < 15 || len(s) > 34 {
		return false
	}
	rem := 0
	feed := func(c byte) bool {
		switch {
		case c >= '0' && c <= '9':
			rem = (rem*10 + int(c-'0')) % 97
		case c >= 'A' && c <= 'Z':
			rem = (rem*100 + int(c-'A') + 10) % 97
		default:
			return false
		}
		return true
	}
	for _, c := range s[4:] {
		if !feed(c) {
			return false
		}
	}
	for _, c := range s[:4] {
		if !feed(c) {
			return false
		}
	}
	return rem == 1
}

// scanIBAN detects check-valid IBANs, validating the check digits before any
// string is built.
func scanIBAN(data []byte) []Match {
	var out []Match
	for i := 0; i+15 <= len(data); i++ {
		c := data[i]
		if c < 'A' || c > 'Z' {
			continue
		}
		if i > 0 && (isDigit(data[i-1]) || (data[i-1] >= 'A' && data[i-1] <= 'Z')) {
			continue
		}
		// Country code (2 letters) + 2 check digits + up to 30 alnum.
		if i+4 > len(data) || data[i+1] < 'A' || data[i+1] > 'Z' || !isDigit(data[i+2]) || !isDigit(data[i+3]) {
			continue
		}
		j := i + 4
		for j < len(data) && j-i < 34 {
			ch := data[j]
			if isDigit(ch) || (ch >= 'A' && ch <= 'Z') {
				j++
				continue
			}
			break
		}
		if j-i >= 15 && ibanMod97(data[i:j]) {
			cand := string(data[i:j])
			out = append(out, Match{
				Kind:       KindIBAN,
				Start:      i,
				End:        j,
				Value:      cand,
				Masked:     cand[:4] + strings.Repeat("*", len(cand)-8) + cand[len(cand)-4:],
				Redacted:   "[IBAN REDACTED]",
				Compliance: []string{RefORQ},
			})
			i = j - 1
		}
	}
	return out
}

// Scan inspects data and returns every match, ordered by offset.
func Scan(data []byte) Report {
	if len(data) > MaxScanBytes {
		data = data[:MaxScanBytes]
	}
	var matches []Match
	matches = append(matches, scanPAN(data)...)
	matches = append(matches, scanContextValues(data)...)
	matches = append(matches, scanPINFL(data)...)
	matches = append(matches, scanIBAN(data)...)
	sort.SliceStable(matches, func(i, j int) bool { return matches[i].Start < matches[j].Start })
	byKind := map[Kind]int{}
	for _, m := range matches {
		byKind[m.Kind]++
	}
	return Report{Matches: matches, ByKind: byKind}
}

// Redact replaces every detected value with its safe form and returns the
// cleaned bytes plus the report of what was removed. The raw values are never
// copied into the output.
func Redact(data []byte) ([]byte, Report) {
	rep := Scan(data)
	if len(rep.Matches) == 0 {
		return data, rep
	}
	var b strings.Builder
	last := 0
	for _, m := range rep.Matches {
		if m.Start < last {
			continue
		}
		b.Write(data[last:m.Start])
		b.WriteString(m.Redacted)
		last = m.End
	}
	b.Write(data[last:])
	return []byte(b.String()), rep
}

// JSON returns the report as indented JSON. It is the only serialization
// Sift uses, and it cannot carry the raw values because Match.Value is
// excluded from the encoding.
func (r Report) JSON() []byte {
	raw, _ := json.MarshalIndent(r, "", "  ")
	return raw
}
