package ldap

// ops.go — the LDAP operations the client uses: bind, search, StartTLS and
// unbind (RFC 4511). Every response is matched to its message id, and every
// result code is checked; a server error is never treated as success.

import (
	"context"
	"crypto/tls"
	"fmt"
	"strings"
)

// send writes one LDAPMessage { messageID, op } and returns the id.
func (c *conn) send(opTag byte, opBody []byte) (int, error) {
	id := c.nextID()
	msg := tlv(tagSequence, append(berInt(tagInteger, id), tlv(opTag, opBody)...))
	if _, err := c.nc.Write(msg); err != nil {
		return 0, err
	}
	return id, nil
}

// readMessage reads one LDAPMessage and returns (messageID, protocol op).
func (c *conn) readMessage() (int, element, error) {
	el, err := readTLV(c.br)
	if err != nil {
		return 0, element{}, err
	}
	if el.Tag != tagSequence {
		return 0, element{}, fmt.Errorf("ldap: expected LDAPMessage, got tag %#x", el.Tag)
	}
	parts, err := parseTLVs(el.Val)
	if err != nil {
		return 0, element{}, err
	}
	if len(parts) < 2 {
		return 0, element{}, fmt.Errorf("ldap: LDAPMessage has %d parts", len(parts))
	}
	id, err := asInt(parts[0])
	if err != nil {
		return 0, element{}, err
	}
	return id, parts[1], nil
}

// parseResult decodes a resultCode/matchedDN/diagnosticMessage triple.
func parseResult(val []byte) (code int, msg string, err error) {
	parts, err := parseTLVs(val)
	if err != nil {
		return 0, "", err
	}
	if len(parts) < 3 {
		return 0, "", fmt.Errorf("ldap: short result (%d parts)", len(parts))
	}
	code, err = asInt(parts[0])
	if err != nil {
		return 0, "", err
	}
	return code, string(parts[2].Val), nil
}

// bind performs a simple bind and waits for its response.
func (c *conn) bind(dn, password string) error {
	body := append(berInt(tagInteger, 3), berString(tagOctetString, dn)...)
	body = append(body, berString(0x80, password)...) // [0] simple
	id, err := c.send(appBindRequest, body)
	if err != nil {
		return err
	}
	for {
		mid, op, err := c.readMessage()
		if err != nil {
			return err
		}
		if mid != id {
			continue // a stale response for an earlier operation
		}
		if op.Tag != appBindResponse {
			return fmt.Errorf("ldap: unexpected bind response tag %#x", op.Tag)
		}
		code, msg, err := parseResult(op.Val)
		if err != nil {
			return err
		}
		if code != 0 {
			return fmt.Errorf("ldap: bind rejected (code %d): %s", code, msg)
		}
		return nil
	}
}

// unbind sends the unbind request (no response is defined) and ignores errors.
func (c *conn) unbind() error {
	msg := tlv(tagSequence, append(berInt(tagInteger, c.nextID()), tlv(appUnbindRequest, nil)...))
	_, err := c.nc.Write(msg)
	return err
}

// startTLS upgrades the connection (RFC 4511 §4.14).
func (c *conn) startTLS(ctx context.Context, cfg *tls.Config) error {
	const oid = "1.3.6.1.4.1.1466.20037"
	id, err := c.send(appExtendedRequest, berString(0x80, oid))
	if err != nil {
		return err
	}
	for {
		mid, op, err := c.readMessage()
		if err != nil {
			return err
		}
		if mid != id {
			continue
		}
		if op.Tag != appExtendedResponse {
			return fmt.Errorf("ldap: unexpected StartTLS response tag %#x", op.Tag)
		}
		code, msg, err := parseResult(op.Val)
		if err != nil {
			return err
		}
		if code != 0 {
			return fmt.Errorf("ldap: StartTLS rejected (code %d): %s", code, msg)
		}
		break
	}
	if c.br.Buffered() > 0 {
		return fmt.Errorf("ldap: server sent data after StartTLS response")
	}
	tc := tls.Client(c.nc, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("ldap: StartTLS handshake: %w", err)
	}
	c.nc = tc
	c.br = newBufReader(tc)
	return nil
}

// encodeFilter compiles the supported filter subset: equality, & and |.
func encodeFilter(filter string) ([]byte, error) {
	f := strings.TrimSpace(filter)
	if len(f) < 3 || f[0] != '(' || f[len(f)-1] != ')' {
		return nil, fmt.Errorf("ldap: filter %q is not parenthesized", filter)
	}
	inner := f[1 : len(f)-1]
	if inner == "" {
		return nil, fmt.Errorf("ldap: empty filter")
	}
	if inner[0] == '&' || inner[0] == '|' {
		tag := byte(0xA0)
		if inner[0] == '|' {
			tag = 0xA1
		}
		subs, err := splitFilters(inner[1:])
		if err != nil {
			return nil, err
		}
		if len(subs) == 0 {
			return nil, fmt.Errorf("ldap: empty %c filter", inner[0])
		}
		var body []byte
		for _, sub := range subs {
			enc, err := encodeFilter(sub)
			if err != nil {
				return nil, err
			}
			body = append(body, enc...)
		}
		return tlv(tag, body), nil
	}
	attr, val, ok := strings.Cut(inner, "=")
	if !ok || attr == "" {
		return nil, fmt.Errorf("ldap: unsupported filter %q (only equality, & and |)", filter)
	}
	raw, err := unescapeFilterValue(val)
	if err != nil {
		return nil, err
	}
	ava := append(berString(tagOctetString, attr), berString(tagOctetString, raw)...)
	return tlv(0xA3, ava), nil // equalityMatch [3]
}

// splitFilters splits "(a=b)(c=d)" into its parenthesized parts.
func splitFilters(s string) ([]string, error) {
	var out []string
	for len(s) > 0 {
		depth := 0
		end := -1
		for i := 0; i < len(s); i++ {
			switch s[i] {
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 {
					end = i + 1
				}
			}
			if end >= 0 {
				break
			}
		}
		if end < 0 {
			return nil, fmt.Errorf("ldap: unbalanced filter %q", s)
		}
		out = append(out, s[:end])
		s = s[end:]
	}
	return out, nil
}

// unescapeFilterValue turns RFC 4515 \XX escapes back into raw bytes.
func unescapeFilterValue(s string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		if i+2 >= len(s) {
			return "", fmt.Errorf("ldap: truncated filter escape")
		}
		var v byte
		if _, err := fmt.Sscanf(s[i+1:i+3], "%02x", &v); err != nil {
			return "", fmt.Errorf("ldap: bad filter escape %q", s[i:i+3])
		}
		b.WriteByte(v)
		i += 2
	}
	return b.String(), nil
}

// searchRequestBody builds the body of a subtree search for attrs.
func searchRequestBody(base, filter string, attrs []string) ([]byte, error) {
	f, err := encodeFilter(filter)
	if err != nil {
		return nil, err
	}
	body := berString(tagOctetString, base)
	body = append(body, berInt(tagEnumerated, 2)...) // scope: wholeSubtree
	body = append(body, berInt(tagEnumerated, 0)...) // derefAliases: never
	body = append(body, berInt(tagInteger, 2)...)    // sizeLimit
	body = append(body, berInt(tagInteger, 0)...)    // timeLimit
	body = append(body, berBool(tagBoolean, false)...)
	body = append(body, f...)
	var attrSeq []byte
	for _, a := range attrs {
		attrSeq = append(attrSeq, berString(tagOctetString, a)...)
	}
	body = append(body, tlv(tagSequence, attrSeq)...)
	return body, nil
}

// searchUser finds the user entry and reads groupAttr values.
func (c *conn) searchUser(base, filter, groupAttr string) (string, []string, error) {
	body, err := searchRequestBody(base, filter, []string{groupAttr})
	if err != nil {
		return "", nil, err
	}
	id, err := c.send(appSearchRequest, body)
	if err != nil {
		return "", nil, err
	}
	var dn string
	var groups []string
	found := 0
	for {
		mid, op, err := c.readMessage()
		if err != nil {
			return "", nil, err
		}
		if mid != id {
			continue
		}
		switch op.Tag {
		case appSearchEntry:
			eDN, attrs, err := parseSearchEntry(op.Val)
			if err != nil {
				return "", nil, err
			}
			found++
			dn = eDN
			groups = append(groups, attrs[groupAttr]...)
		case appSearchDone:
			code, msg, err := parseResult(op.Val)
			if err != nil {
				return "", nil, err
			}
			if code != 0 {
				return "", nil, fmt.Errorf("ldap: search failed (code %d): %s", code, msg)
			}
			switch {
			case found == 0:
				return "", nil, ErrNoUser
			case found > 1:
				return "", nil, ErrAmbiguousUser
			}
			return dn, groups, nil
		default:
			return "", nil, fmt.Errorf("ldap: unexpected search response tag %#x", op.Tag)
		}
	}
}

// searchGroups returns every value of attr across the matching entries.
func (c *conn) searchGroups(base, filter, attr string) ([]string, error) {
	body, err := searchRequestBody(base, filter, []string{attr})
	if err != nil {
		return nil, err
	}
	id, err := c.send(appSearchRequest, body)
	if err != nil {
		return nil, err
	}
	var out []string
	for {
		mid, op, err := c.readMessage()
		if err != nil {
			return nil, err
		}
		if mid != id {
			continue
		}
		switch op.Tag {
		case appSearchEntry:
			_, attrs, err := parseSearchEntry(op.Val)
			if err != nil {
				return nil, err
			}
			out = append(out, attrs[attr]...)
		case appSearchDone:
			code, msg, err := parseResult(op.Val)
			if err != nil {
				return nil, err
			}
			if code != 0 {
				return nil, fmt.Errorf("ldap: group search failed (code %d): %s", code, msg)
			}
			return out, nil
		default:
			return nil, fmt.Errorf("ldap: unexpected search response tag %#x", op.Tag)
		}
	}
}

// parseSearchEntry decodes SearchResultEntry into DN and attribute values.
func parseSearchEntry(val []byte) (string, map[string][]string, error) {
	parts, err := parseTLVs(val)
	if err != nil {
		return "", nil, err
	}
	if len(parts) < 2 {
		return "", nil, fmt.Errorf("ldap: short search entry")
	}
	dn := string(parts[0].Val)
	attrs := map[string][]string{}
	attrList, err := parseTLVs(parts[1].Val)
	if err != nil {
		return "", nil, err
	}
	for _, a := range attrList {
		kv, err := parseTLVs(a.Val)
		if err != nil {
			return "", nil, err
		}
		if len(kv) < 2 {
			continue
		}
		name := string(kv[0].Val)
		vals, err := parseTLVs(kv[1].Val)
		if err != nil {
			return "", nil, err
		}
		for _, v := range vals {
			attrs[name] = append(attrs[name], string(v.Val))
		}
	}
	return dn, attrs, nil
}
