package saml

// c14n.go — Exclusive XML Canonicalization 1.0 (exc-c14n), comments excluded.
//
// exc-c14n is what SAML signatures canonicalize with. The rules implemented
// here are the ones in the W3C REC:
//
//   - only "visibly utilized" namespace declarations are rendered (the
//     element's own prefix and the prefixes of its attributes), never the
//     whole in-scope set;
//   - declarations already rendered by an output ancestor with the same value
//     are omitted, and an unprefixed element in no namespace emits
//     xmlns="" only to undeclare an ancestor's default;
//   - attributes are sorted by (namespace URI, local name), no-namespace
//     attributes first;
//   - empty elements are written as start+end tags;
//   - text escapes &, <, > and CR; attribute values escape &, <, ", TAB, LF
//     and CR;
//   - comments and processing instructions are dropped.
//
// The output is compare-tested against libxml2 (xmllint --exc-c14n) in
// c14n_test.go.

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// nsScope is an immutable chain of namespace declarations in scope.
type nsScope struct {
	parent *nsScope
	prefix string
	uri    string
}

func (s *nsScope) lookup(prefix string) (string, bool) {
	if prefix == "xml" {
		return "http://www.w3.org/XML/1998/namespace", true
	}
	for f := s; f != nil; f = f.parent {
		if f.prefix == prefix {
			return f.uri, true
		}
	}
	return "", false
}

// pushScope adds the xmlns declarations of n onto parent.
func pushScope(n *node, parent *nsScope) *nsScope {
	scope := parent
	for _, a := range n.Attrs {
		switch {
		case a.Name.Space == "xmlns":
			scope = &nsScope{parent: scope, prefix: a.Name.Local, uri: a.Value}
		case a.Name.Space == "" && a.Name.Local == "xmlns":
			scope = &nsScope{parent: scope, prefix: "", uri: a.Value}
		}
	}
	return scope
}

// renderedNS tracks the declarations already written by output ancestors.
type renderedNS struct {
	parent *renderedNS
	prefix string
	uri    string
}

func (r *renderedNS) lookup(prefix string) (string, bool) {
	for f := r; f != nil; f = f.parent {
		if f.prefix == prefix {
			return f.uri, true
		}
	}
	return "", false
}

// C14N returns the exclusive canonical form of n (as an apex: ancestors
// contribute their in-scope namespaces but render nothing themselves).
func C14N(n *node) (string, error) {
	if n == nil {
		return "", errors.New("saml: cannot canonicalize a nil node")
	}
	var chain []*node
	for c := n; c != nil; c = c.Parent {
		chain = append(chain, c)
	}
	var scope *nsScope
	for i := len(chain) - 1; i >= 0; i-- {
		scope = pushScope(chain[i], scope)
	}
	var b strings.Builder
	if err := c14nElement(n, scope, nil, &b); err != nil {
		return "", err
	}
	return b.String(), nil
}

func c14nElement(n *node, parentScope *nsScope, rendered *renderedNS, b *strings.Builder) error {
	scope := pushScope(n, parentScope)

	// Visibly utilized prefixes: the element's own prefix and every
	// attribute prefix. Unprefixed attributes are in no namespace, so they
	// never pull in the default namespace.
	used := map[string]struct{}{n.Name.Space: {}}
	for _, a := range n.Attrs {
		if a.Name.Space == "" || a.Name.Space == "xmlns" {
			continue
		}
		used[a.Name.Space] = struct{}{}
	}
	prefixes := make([]string, 0, len(used))
	for p := range used {
		prefixes = append(prefixes, p)
	}
	sort.Strings(prefixes) // "" (default) sorts first

	cur := rendered
	var decls []string
	for _, p := range prefixes {
		uri, ok := scope.lookup(p)
		if !ok && p != "" {
			return fmt.Errorf("saml: canonicalize: undeclared namespace prefix %q", p)
		}
		prev, wasRendered := cur.lookup(p)
		if wasRendered && prev == uri {
			continue
		}
		switch {
		case p == "" && uri == "":
			if wasRendered && prev != "" {
				decls = append(decls, `xmlns=""`)
				cur = &renderedNS{parent: cur, prefix: "", uri: ""}
			}
		case p == "":
			decls = append(decls, `xmlns="`+c14nAttrValue(uri)+`"`)
			cur = &renderedNS{parent: cur, prefix: "", uri: uri}
		default:
			decls = append(decls, `xmlns:`+p+`="`+c14nAttrValue(uri)+`"`)
			cur = &renderedNS{parent: cur, prefix: p, uri: uri}
		}
	}

	// Attributes: no-namespace first by local name, then by (URI, local).
	type sortableAttr struct {
		a     attrValue
		uri   string
		local string
	}
	attrs := make([]sortableAttr, 0, len(n.Attrs))
	for _, a := range n.Attrs {
		if a.Name.Space == "xmlns" || (a.Name.Space == "" && a.Name.Local == "xmlns") {
			continue
		}
		uri := ""
		if a.Name.Space != "" {
			var ok bool
			uri, ok = scope.lookup(a.Name.Space)
			if !ok {
				return fmt.Errorf("saml: canonicalize: undeclared attribute prefix %q", a.Name.Space)
			}
		}
		attrs = append(attrs, sortableAttr{a: attrValue{prefix: a.Name.Space, local: a.Name.Local, value: a.Value}, uri: uri, local: a.Name.Local})
	}
	sort.SliceStable(attrs, func(i, j int) bool {
		x, y := attrs[i], attrs[j]
		if x.uri != y.uri {
			if x.uri == "" {
				return true
			}
			if y.uri == "" {
				return false
			}
			return x.uri < y.uri
		}
		return x.local < y.local
	})

	// Start tag.
	b.WriteString("<")
	if n.Name.Space != "" {
		b.WriteString(n.Name.Space)
		b.WriteString(":")
	}
	b.WriteString(n.Name.Local)
	for _, d := range decls {
		b.WriteString(" ")
		b.WriteString(d)
	}
	for _, a := range attrs {
		b.WriteString(" ")
		if a.a.prefix != "" {
			b.WriteString(a.a.prefix)
			b.WriteString(":")
		}
		b.WriteString(a.a.local)
		b.WriteString(`="`)
		b.WriteString(c14nAttrValue(a.a.value))
		b.WriteString(`"`)
	}
	b.WriteString(">")

	// Children in document order: text runs and elements interleaved exactly
	// as parsed.
	for _, it := range n.Items {
		if it.El != nil {
			if err := c14nElement(it.El, scope, cur, b); err != nil {
				return err
			}
			continue
		}
		if it.Text != "" {
			b.WriteString(c14nText(it.Text))
		}
	}

	// End tag (always written, even for empty elements).
	b.WriteString("</")
	if n.Name.Space != "" {
		b.WriteString(n.Name.Space)
		b.WriteString(":")
	}
	b.WriteString(n.Name.Local)
	b.WriteString(">")
	return nil
}

// attrValue is one raw attribute.
type attrValue struct {
	prefix string
	local  string
	value  string
}

// c14nText escapes character data for exc-c14n.
func c14nText(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '\r':
			b.WriteString("&#xD;")
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// c14nAttrValue escapes an attribute value for exc-c14n.
func c14nAttrValue(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '"':
			b.WriteString("&quot;")
		case '\t':
			b.WriteString("&#x9;")
		case '\n':
			b.WriteString("&#xA;")
		case '\r':
			b.WriteString("&#xD;")
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}
