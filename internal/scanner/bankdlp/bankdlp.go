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
	"encoding/json"
	"sort"
	"strconv"
	"strings"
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

// cardBrand returns the brand of a digit string, or "".
func cardBrand(digits string) string {
	for _, c := range cardPrefixes {
		if len(digits) >= c.digits && strings.HasPrefix(digits, c.prefix) {
			return c.brand
		}
	}
	return ""
}

// luhn reports whether a digit string passes the Luhn mod-10 checksum.
func luhn(digits string) bool {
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

// contextLabel reports whether a card-context word appears in the window
// before off.
func contextLabel(data []byte, off int) bool {
	start := off - 32
	if start < 0 {
		start = 0
	}
	window := strings.ToLower(string(data[start:off]))
	for _, label := range []string{"card", "pan", "cvv", "cvc", "credit", "debit", "payment"} {
		if strings.Contains(window, label) {
			return true
		}
	}
	return false
}

// digitRun reads a card-shaped digit run starting at i: digits with spaces and
// dashes between them. It stops at any other byte. It returns the digits, the
// end offset (exclusive) and whether the run was terminated by a non-digit
// boundary rather than the start of another digit sequence.
func digitRun(data []byte, i int) (digits string, end int, ok bool) {
	var b strings.Builder
	j := i
	lastDigit := -1
	for j < len(data) {
		c := data[j]
		if isDigit(c) {
			lastDigit = b.Len()
			b.WriteByte(c)
			j++
			continue
		}
		if separator(c) && b.Len() > 0 {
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
	digits = b.String()
	if len(digits) < 13 || len(digits) > 19 {
		return "", i, false
	}
	// A run glued to another digit group (e.g. a 20-digit id) is not a card.
	if j < len(data) && isDigit(data[j]) {
		return "", i, false
	}
	_ = lastDigit
	return digits, j, true
}

// scanPAN detects Luhn-valid card numbers with a known brand, or with a card
// label next to them.
func scanPAN(data []byte) []Match {
	var out []Match
	for i := 0; i < len(data); i++ {
		if !isDigit(data[i]) {
			continue
		}
		// Do not start inside a longer digit sequence.
		if i > 0 && (isDigit(data[i-1]) || data[i-1] == '-') {
			continue
		}
		digits, end, ok := digitRun(data, i)
		if !ok {
			continue
		}
		if !luhn(digits) {
			continue
		}
		brand := cardBrand(digits)
		if brand == "" && !contextLabel(data, i) {
			continue
		}
		comp := []string{RefPCI34}
		if brand == "uzcard" || brand == "humo" {
			comp = append(comp, RefORQ)
		}
		out = append(out, Match{
			Kind:       KindPAN,
			Brand:      brand,
			Start:      i,
			End:        end,
			Value:      string(data[i:end]),
			Masked:     maskPAN(digits),
			Redacted:   maskPAN(digits),
			Compliance: comp,
		})
		i = end - 1
	}
	return out
}

// maskPAN is the PCI display form: the first four digits (the issuer prefix)
// and the last four, everything between replaced.
func maskPAN(digits string) string {
	if len(digits) <= 8 {
		return strings.Repeat("*", len(digits))
	}
	middle := strings.Repeat("*", len(digits)-8)
	var groups []string
	for len(middle) > 4 {
		groups = append(groups, middle[:4])
		middle = middle[4:]
	}
	if middle != "" {
		groups = append(groups, middle)
	}
	return digits[:4] + " " + strings.Join(groups, " ") + " " + digits[len(digits)-4:]
}

// scanContextValues finds labeled CVV and track-data leaks.
func scanContextValues(data []byte) []Match {
	var out []Match
	lower := strings.ToLower(string(data))
	for _, key := range []string{`"cvv"`, `"cvc"`, `"cvv2"`, `"cvc2"`, `"security_code"`, `"card_verification"`, "cvv:", "cvc:"} {
		for off := 0; ; {
			k := strings.Index(lower[off:], key)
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
			if n == 3 || n == 4 {
				// The value must end at a boundary, not inside a longer number.
				if j >= len(data) || !isDigit(data[j]) {
					v := string(data[start:j])
					out = append(out, Match{
						Kind:       KindCVV,
						Start:      start,
						End:        j,
						Value:      v,
						Masked:     strings.Repeat("*", len(v)),
						Redacted:   "[CVV REDACTED]",
						Compliance: []string{RefPCI32, RefPCI34},
					})
				}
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
		seg := string(data[i:j])
		if strings.ContainsAny(seg, "^=") {
			out = append(out, Match{
				Kind:       KindTrack,
				Start:      i,
				End:        j,
				Value:      seg,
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
	start := off - 24
	if start < 0 {
		start = 0
	}
	w := strings.ToLower(string(data[start:off]))
	for _, label := range []string{"pinfl", "jshshir", "jshshir", "жшшир", "пинфл", "inn"} {
		if strings.Contains(w, label) {
			return true
		}
	}
	return false
}

// validPINFLDate checks the DDMMYY digits of a PINFL (positions 1..7) as a
// real calendar date.
func validPINFLDate(s string) bool {
	if len(s) < 7 {
		return false
	}
	day, err1 := strconv.Atoi(s[1:3])
	month, err2 := strconv.Atoi(s[3:5])
	year, err3 := strconv.Atoi(s[5:7])
	if err1 != nil || err2 != nil || err3 != nil {
		return false
	}
	return day >= 1 && day <= 31 && month >= 1 && month <= 12 && year >= 0 && year <= 99
}

// scanPINFL detects 14-digit Uzbek PINFL values: labeled ones always, unlabeled
// ones only when the century/gender digit and the embedded birth date are
// plausible (that structure is what keeps a random 14-digit counter out).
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
		v := string(data[i:j])
		labeled := pinflContext(data, i)
		// PINFL starts 3-6 (gender + century: 3/4 = 1900s, 5/6 = 2000s).
		plausible := (v[0] == '3' || v[0] == '4' || v[0] == '5' || v[0] == '6') && validPINFLDate(v)
		if !labeled && !plausible {
			i = j - 1
			continue
		}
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

// ibanMod97 validates the ISO 13616 check digits.
func ibanMod97(s string) bool {
	if len(s) < 15 || len(s) > 34 {
		return false
	}
	rearranged := s[4:] + s[:4]
	rem := 0
	for i := 0; i < len(rearranged); i++ {
		c := rearranged[i]
		switch {
		case c >= '0' && c <= '9':
			rem = (rem*10 + int(c-'0')) % 97
		case c >= 'A' && c <= 'Z':
			n := int(c-'A') + 10
			rem = (rem*100 + n) % 97
		default:
			return false
		}
	}
	return rem == 1
}

// scanIBAN detects check-valid IBANs.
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
		cand := string(data[i:j])
		if len(cand) >= 15 && ibanMod97(cand) {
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
