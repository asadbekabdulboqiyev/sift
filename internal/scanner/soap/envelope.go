package soap

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Envelope builds a SOAP envelope for the given operation and parameters.
// version must be "1.1" or "1.2" (empty defaults to the operation's version,
// then to "1.1"). Parameter values are XML-escaped. The operation name is
// used as the body element (local name); if the operation carries a target
// namespace it is not assumed, keeping the builder generic.
func Envelope(op Operation, params map[string]string, version string) ([]byte, error) {
	if strings.TrimSpace(op.Name) == "" {
		return nil, errors.New("soap: operation name is required")
	}
	v := normalizeVersion(version)
	if v == "" {
		v = normalizeVersion(op.SOAPVersion)
	}
	if v == "" {
		v = "1.1"
	}

	envNS := NamespaceSOAP11
	if v == "1.2" {
		envNS = NamespaceSOAP12
	}

	var buf bytes.Buffer
	buf.WriteString(xml.Header)
	buf.WriteString(`<soap:Envelope xmlns:soap="`)
	buf.WriteString(envNS)
	buf.WriteString(`">`)
	buf.WriteString(`<soap:Body>`)

	// Operation wrapper element.
	buf.WriteString("<")
	writeXMLName(&buf, op.Name)
	buf.WriteString(">")

	// Emit params in stable order for deterministic output.
	keys := make([]string, 0, len(params))
	for k := range params {
		if strings.TrimSpace(k) == "" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	// If the operation declares message parts and caller gave no params,
	// emit empty elements for the declared parts to produce a well-formed
	// request skeleton.
	if len(keys) == 0 && len(params) == 0 && len(op.MessageParts) > 0 {
		for _, p := range op.MessageParts {
			name := p.Name
			if name == "" {
				name = localName(p.Element)
			}
			if name == "" {
				continue
			}
			buf.WriteString("<")
			writeXMLName(&buf, name)
			buf.WriteString("/>")
		}
	} else {
		for _, k := range keys {
			buf.WriteString("<")
			writeXMLName(&buf, k)
			buf.WriteString(">")
			if err := xml.EscapeText(&buf, []byte(params[k])); err != nil {
				return nil, fmt.Errorf("soap: escape param %q: %w", k, err)
			}
			buf.WriteString("</")
			writeXMLName(&buf, k)
			buf.WriteString(">")
		}
	}

	buf.WriteString("</")
	writeXMLName(&buf, op.Name)
	buf.WriteString(">")
	buf.WriteString(`</soap:Body></soap:Envelope>`)
	return buf.Bytes(), nil
}

// ActionHeader returns the SOAPAction header value for SOAP 1.1 requests.
// For SOAP 1.2 the action is carried in Content-Type; this returns "" and
// callers should not set the SOAPAction header.
// For SOAP 1.1 the header is required by spec (may be an empty string).
func ActionHeader(op Operation, version string) string {
	v := normalizeVersion(version)
	if v == "" {
		v = normalizeVersion(op.SOAPVersion)
	}
	if v == "1.2" {
		return ""
	}
	// SOAP 1.1 requires the SOAPAction HTTP header (possibly empty).
	return op.SOAPAction
}

// ContentTypeForVersion returns the appropriate Content-Type for the SOAP version.
func ContentTypeForVersion(version string, action string) string {
	v := normalizeVersion(version)
	if v == "1.2" {
		ct := "application/soap+xml; charset=utf-8"
		if strings.TrimSpace(action) != "" {
			ct += "; action=\"" + headerSafe(action) + "\""
		}
		return ct
	}
	return "text/xml; charset=utf-8"
}

func normalizeVersion(v string) string {
	v = strings.TrimSpace(strings.ToLower(v))
	switch v {
	case "1.1", "soap1.1", "soap11", "11":
		return "1.1"
	case "1.2", "soap1.2", "soap12", "12":
		return "1.2"
	default:
		return ""
	}
}

// writeXMLName writes a minimally validated XML local name. If the name is
// not a safe XML identifier, it falls back to a generic placeholder to avoid
// producing malformed XML; callers should provide sane names.
func writeXMLName(buf *bytes.Buffer, name string) {
	name = strings.TrimSpace(name)
	name = localName(name)
	if name == "" || !isSafeXMLName(name) {
		buf.WriteString("_arg")
		return
	}
	buf.WriteString(name)
}

func isSafeXMLName(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		if i == 0 {
			if !isNameStart(r) {
				return false
			}
			continue
		}
		if !isNameChar(r) {
			return false
		}
	}
	return true
}

func isNameStart(r rune) bool {
	return (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == '_' || r == ':'
}

func isNameChar(r rune) bool {
	return isNameStart(r) || (r >= '0' && r <= '9') || r == '-' || r == '.'
}

func headerSafe(s string) string {
	// Strip CR/LF and quotes to prevent header injection.
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	s = strings.ReplaceAll(s, "\"", "")
	return s
}
