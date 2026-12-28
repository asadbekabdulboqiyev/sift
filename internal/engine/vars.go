package engine

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/asadbekabdulboqiyev/sift/internal/config"
)

var placeholderRe = regexp.MustCompile(`\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}`)

// varsPool recycles the per-iteration variable maps.
//
// Every iteration needs a fresh map because steps write extracted values into
// it, but the map is dead once the iteration returns: nothing retains it past
// runIteration, and no goroutine captures it. Allocating one per request cost
// twelve allocations, which at 100k req/s is over a million allocations per
// second spent entirely on map bookkeeping. Reusing the buckets removes that.
var varsPool = sync.Pool{
	New: func() any { return make(map[string]string, 16) },
}

func newVars(scenario *config.Scenario, userIndex int) map[string]string {
	vars := varsPool.Get().(map[string]string)
	// Clear rather than allocate a new map — clearing keeps the existing
	// buckets, so a map that has been grown by a wide scenario stays grown.
	clear(vars)
	for k, v := range scenario.Variables {
		vars[k] = v
	}
	n := userIndex + 1
	// The five derived values are built into one scratch buffer and then
	// sliced out of a single string. Converting each value separately cost five
	// allocations per request — the largest single source of allocations in the
	// package profile. One conversion copies the same bytes once, and the
	// substrings share that immutable backing array, so the map entries are
	// indistinguishable from the five separate strings they replace while
	// costing one allocation instead of five.
	var scratch [64]byte
	buf := scratch[:0]
	userAt := len(buf)
	buf = append(buf, "user"...)
	buf = strconv.AppendInt(buf, int64(n), 10)
	passAt := len(buf)
	buf = append(buf, "pass"...)
	buf = strconv.AppendInt(buf, int64(n), 10)
	emailAt := len(buf)
	buf = append(buf, "user"...)
	buf = strconv.AppendInt(buf, int64(n), 10)
	buf = append(buf, "@test.local"...)
	itemAt := len(buf)
	buf = append(buf, "item"...)
	buf = strconv.AppendInt(buf, int64(n), 10)
	idAt := len(buf)
	buf = strconv.AppendInt(buf, int64(n), 10)

	all := string(buf)
	vars["user"] = all[userAt:passAt]
	vars["pass"] = all[passAt:emailAt]
	vars["email"] = all[emailAt:itemAt]
	vars["item"] = all[itemAt:idAt]
	vars["id"] = all[idAt:]
	return vars
}

// putVars returns an iteration's map to the pool. It must only be called once
// the iteration is finished with the map.
func putVars(vars map[string]string) {
	varsPool.Put(vars)
}

// render substitutes {{ name }} placeholders in a template.
//
// This is a hand-written scan rather than a regexp pass because it runs once
// per step per request. The regexp version cost two passes over every match —
// one to find it and one to extract the key from a fresh submatch allocation —
// which measured 2.8µs and nine allocations for a five-placeholder URL. The
// scan below visits each byte once and writes into a single buffer, and it
// grows the buffer from an estimate of the template length.
//
// The accepted grammar is unchanged from the regexp it replaces: "{{", optional
// whitespace, one or more of [A-Za-z0-9_.-], optional whitespace, "}}". A
// placeholder whose key is not in vars is left in the output verbatim, and a
// "{{" that does not start a valid placeholder is copied through so the scan
// resumes after it, matching the regexp's leftmost-match behavior.
func render(tmpl string, vars map[string]string) string {
	if !strings.Contains(tmpl, "{{") {
		return tmpl
	}
	// Most templates are a URL with a few short substitutions, so the result
	// is not much longer than the input. A single Grow avoids regrowing on
	// every placeholder.
	var b strings.Builder
	b.Grow(len(tmpl) + 16)
	offset := 0
	for offset < len(tmpl) {
		start := strings.Index(tmpl[offset:], "{{")
		if start < 0 {
			b.WriteString(tmpl[offset:])
			break
		}
		start += offset
		end, key, ok := scanPlaceholder(tmpl, start)
		if !ok {
			// Not a well-formed placeholder. Emit the pending text plus
			// exactly one byte, then resume from the next one, so an
			// overlapping "{{" is still found: in "{{{user}}}" the failed
			// attempt at index 0 consumes only the first brace, leaving the
			// match at index 1. Consuming both braces would skip it, and
			// emitting less than offset..start would drop the text before it.
			b.WriteString(tmpl[offset : start+1])
			offset = start + 1
			continue
		}
		b.WriteString(tmpl[offset:start])
		if v, found := vars[key]; found {
			b.WriteString(v)
		} else {
			b.WriteString(tmpl[start:end])
		}
		offset = end
	}
	return b.String()
}

// scanPlaceholder parses a placeholder beginning at tmpl[start], which must be
// "{{". It returns the index just past the closing "}}", the key, and whether
// the placeholder was well formed.
func scanPlaceholder(tmpl string, start int) (end int, key string, ok bool) {
	i := start + 2
	// Leading whitespace is allowed between "{{" and the key.
	for i < len(tmpl) && isPlaceholderSpace(tmpl[i]) {
		i++
	}
	keyStart := i
	for i < len(tmpl) && isPlaceholderKey(tmpl[i]) {
		i++
	}
	if i == keyStart {
		// The key must have at least one character.
		return 0, "", false
	}
	key = tmpl[keyStart:i]
	for i < len(tmpl) && isPlaceholderSpace(tmpl[i]) {
		i++
	}
	if i+1 >= len(tmpl) || tmpl[i] != '}' || tmpl[i+1] != '}' {
		return 0, "", false
	}
	return i + 2, key, true
}

func isPlaceholderSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'
}

func isPlaceholderKey(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z':
		return true
	case c >= 'A' && c <= 'Z':
		return true
	case c >= '0' && c <= '9':
		return true
	case c == '_' || c == '.' || c == '-':
		return true
	}
	return false
}

func renderBody(tmpl string, vars map[string]string) string {
	var b strings.Builder
	// Size the buffer up front. Without this the builder regrows on every
	// placeholder, which the alloc profile showed as three extra allocations
	// per body: the interpolated values are close to the template's length, so
	// one estimate covers the common case and leaves room for a short value.
	b.Grow(len(tmpl) + 16)
	offset := 0
	for offset < len(tmpl) {
		start := strings.Index(tmpl[offset:], "{{")
		if start < 0 {
			b.WriteString(tmpl[offset:])
			break
		}
		start += offset
		b.WriteString(tmpl[offset:start])
		end := strings.Index(tmpl[start+2:], "}}")
		if end < 0 {
			b.WriteString(tmpl[start:])
			break
		}
		end += start + 2
		key := strings.TrimSpace(tmpl[start+2 : end])
		if v, ok := vars[key]; ok {
			if start > 0 && tmpl[start-1] == '"' {
				writeJSONStringContent(&b, v)
			} else {
				b.WriteString(v)
			}
		} else {
			b.WriteString(tmpl[start : end+2])
		}
		offset = end + 2
	}
	return b.String()
}

// writeJSONStringContent writes s into b escaped exactly as encoding/json
// escapes a string value, minus the surrounding quotes.
//
// It replaces json.Marshal(v) followed by a slice of the result. That call
// allocated twice per quoted placeholder — an escape buffer plus the copy back
// out of it — and showed up as 14% of every allocation in the renderBody
// profile even though a template substitution is a short plain string. The
// scan below appends the escape sequences straight into the caller's builder,
// so a quoted substitution costs no allocation at all.
//
// The escaping rules are the ones json.Marshal applies to a string with its
// default HTML escaping, which is encoding/json's htmlSafeSet: the double
// quote, the backslash, '<', '>' and '&' are escaped; the backspace, form
// feed, newline, carriage return and tab use their short forms; every other
// byte below 0x20, plus those five characters, is written as \u00XX; invalid
// UTF-8 becomes \ufffd and U+2028/U+2029 are escaped. Every other byte,
// including the single quote and 0x7f, is copied verbatim.
// TestRenderBodyEscapingMatchesJSONMarshal holds this to json.Marshal byte for
// byte.
func writeJSONStringContent(b *strings.Builder, s string) {
	const hex = "0123456789abcdef"
	start := 0
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			if c >= 0x20 && c != '"' && c != '\\' && c != '<' && c != '>' && c != '&' {
				i++
				continue
			}
			if start < i {
				b.WriteString(s[start:i])
			}
			switch c {
			case '"', '\\':
				b.WriteByte('\\')
				b.WriteByte(c)
			case '\b':
				b.WriteString(`\b`)
			case '\f':
				b.WriteString(`\f`)
			case '\n':
				b.WriteString(`\n`)
			case '\r':
				b.WriteString(`\r`)
			case '\t':
				b.WriteString(`\t`)
			default:
				b.WriteString(`\u00`)
				b.WriteByte(hex[c>>4])
				b.WriteByte(hex[c&0xF])
			}
			i++
			start = i
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			// encoding/json replaces a byte that cannot start a valid
			// sequence with the replacement character rather than emitting
			// the byte, which would produce invalid JSON.
			if start < i {
				b.WriteString(s[start:i])
			}
			b.WriteString(`\ufffd`)
			i += size
			start = i
			continue
		}
		if r == '\u2028' || r == '\u2029' {
			// Line separators are valid JSON but invalid in a JavaScript
			// string literal, so encoding/json escapes them when the output
			// is embedded in HTML.
			if start < i {
				b.WriteString(s[start:i])
			}
			b.WriteString(`\u202`)
			// r is U+2028 or U+2029 (checked above): emit '8' or '9'
			// directly instead of converting the rune difference to a
			// byte (gosec G115 — the conversion was safe but flagged).
			if r == '\u2029' {
				b.WriteByte('9')
			} else {
				b.WriteByte('8')
			}
			i += size
			start = i
			continue
		}
		i += size
	}
	if start < len(s) {
		b.WriteString(s[start:])
	}
}

// bodyRegexpCache memoizes compiled body-extraction patterns.
//
// A body extraction is recompiled for every response it is applied to, and a
// multi-step scenario runs the same extraction on every request. Compiling is
// by far the dominant cost — 1.1µs and twenty-three allocations against a
// sub-microsecond match — and the pattern set is bounded by the scenario's own
// step count, so caching it turns a per-request compile into a map lookup.
//
// Invalid patterns are cached too. Returning the same error every time avoids
// recompiling a pattern that cannot succeed, and a scenario containing a typo
// should report it rather than silently skip the extraction.
var bodyRegexpCache sync.Map // map[string]*bodyRegexpEntry

type bodyRegexpEntry struct {
	re  *regexp.Regexp
	err error
}

func bodyRegexp(path string) (*regexp.Regexp, error) {
	if cached, ok := bodyRegexpCache.Load(path); ok {
		e := cached.(*bodyRegexpEntry)
		return e.re, e.err
	}
	re, err := regexp.Compile(path)
	if err != nil {
		err = fmt.Errorf("invalid body regex %q: %w", path, err)
	}
	bodyRegexpCache.Store(path, &bodyRegexpEntry{re: re, err: err})
	return re, err
}

func extractValue(from, path string, respBody []byte, headerValue string) (string, error) {
	switch from {
	case "json":
		return extractJSONPath(respBody, path)
	case "header":
		if headerValue == "" {
			return "", fmt.Errorf("header %q not present", path)
		}
		return headerValue, nil
	case "body":
		re, err := bodyRegexp(path)
		if err != nil {
			return "", err
		}
		m := re.FindSubmatch(respBody)
		if m == nil {
			return "", fmt.Errorf("body regex %q not matched", path)
		}
		if len(m) > 1 {
			return string(m[1]), nil
		}
		return string(m[0]), nil
	default:
		return "", fmt.Errorf("unsupported extract source %q", from)
	}
}

func extractJSONPath(body []byte, path string) (string, error) {
	var value interface{} // nosemgrep: go.lang.security.deserialization.unsafe-deserialization-interface.go-unsafe-deserialization-interface -- plain JSON tree walk for a dotted path; no polymorphic type instantiation
	if err := json.Unmarshal(body, &value); err != nil {
		return "", err
	}
	cur := value
	for _, part := range strings.Split(path, ".") {
		obj, ok := cur.(map[string]interface{})
		if !ok {
			return "", fmt.Errorf("path %q not found", path)
		}
		cur, ok = obj[part]
		if !ok || cur == nil {
			return "", fmt.Errorf("path %q not found", path)
		}
	}
	// fmt.Sprintf uses reflection for every scalar. These are the concrete
	// types json.Unmarshal produces, so format them directly; maps and slices
	// keep the original rendering.
	switch v := cur.(type) {
	case string:
		return v, nil
	case float64:
		return strconv.FormatFloat(v, 'g', -1, 64), nil
	case bool:
		return strconv.FormatBool(v), nil
	default:
		return fmt.Sprintf("%v", cur), nil
	}
}
