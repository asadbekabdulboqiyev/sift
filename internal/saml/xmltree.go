package saml

// xmltree.go — a small namespace-aware XML tree.
//
// It is parsed with encoding/xml's RawToken so prefixes are preserved: canonical
// XML is defined over the serialized form (prefixes, namespace declarations,
// attribute order), so a parser that resolves namespaces away (Token) could not
// reproduce the signed bytes. Resolution happens where it is needed (c14n and
// signature checking), against the in-scope declarations.

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

// maxXMLBytes bounds a SAML document (SAML Responses are small).
const maxXMLBytes = 8 << 20

// node is one XML element. Name.Space holds the raw prefix ("" for none) and
// Name.Local the local name; Attrs are raw, including xmlns declarations.
//
// Children keep mixed content in document order: a text run and an element
// alternate exactly as they appeared, which canonicalization requires (moving
// all text to the front changes the signed bytes).
type node struct {
	Name   xml.Name
	Attrs  []xml.Attr
	Items  []item
	Parent *node
}

// item is either a text run (El == nil) or a child element.
type item struct {
	Text string
	El   *node
}

// children returns the child elements in document order.
func (n *node) children() []*node {
	if n == nil {
		return nil
	}
	out := make([]*node, 0, len(n.Items))
	for _, it := range n.Items {
		if it.El != nil {
			out = append(out, it.El)
		}
	}
	return out
}

// parseXML builds the tree for the first element in raw.
func parseXML(raw []byte) (*node, error) {
	if len(raw) == 0 {
		return nil, errors.New("saml: empty XML document")
	}
	if len(raw) > maxXMLBytes {
		return nil, fmt.Errorf("saml: XML document exceeds %d bytes", maxXMLBytes)
	}
	dec := xml.NewDecoder(bytes.NewReader(raw))
	// No DTD, no external entities: Strict rejects undefined entities and
	// entity declarations are refused below.
	root := &node{}
	cur := root
	depth := 0
	for {
		tok, err := dec.RawToken()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("saml: parse XML: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			if depth > 64 {
				return nil, errors.New("saml: XML nesting too deep")
			}
			n := &node{Name: t.Name, Attrs: t.Attr, Parent: cur}
			cur.Items = append(cur.Items, item{El: n})
			cur = n
		case xml.EndElement:
			depth--
			cur = cur.Parent
		case xml.CharData:
			if len(t) == 0 {
				continue
			}
			// Merge with the previous text run so adjacent CharData tokens
			// stay one run.
			if k := len(cur.Items) - 1; k >= 0 && cur.Items[k].El == nil {
				cur.Items[k].Text += string(t)
			} else {
				cur.Items = append(cur.Items, item{Text: string(t)})
			}
		case xml.Directive:
			return nil, errors.New("saml: XML directives (DTD) are not accepted")
		case xml.Comment, xml.ProcInst:
			// Dropped: exc-c14n without comments.
		}
	}
	if depth != 0 {
		return nil, errors.New("saml: unbalanced XML")
	}
	if len(root.children()) != 1 {
		return nil, fmt.Errorf("saml: expected one root element, found %d", len(root.children()))
	}
	return root.children()[0], nil
}

// child returns the first direct child with the local name.
func child(n *node, local string) *node {
	if n == nil {
		return nil
	}
	for _, c := range n.children() {
		if c.Name.Local == local {
			return c
		}
	}
	return nil
}

// childrenNamed returns every direct child with the local name.
func childrenNamed(n *node, local string) []*node {
	if n == nil {
		return nil
	}
	var out []*node
	for _, c := range n.children() {
		if c.Name.Local == local {
			out = append(out, c)
		}
	}
	return out
}

// attr returns the value of the attribute with the local name in no namespace.
func attr(n *node, local string) string {
	if n == nil {
		return ""
	}
	for _, a := range n.Attrs {
		if a.Name.Local == local && a.Name.Space == "" {
			return a.Value
		}
	}
	return ""
}

// walk visits n and every descendant in document order.
func walk(n *node, fn func(*node) bool) {
	if n == nil || !fn(n) {
		return
	}
	for _, c := range n.children() {
		walk(c, fn)
	}
}

// find returns the first node (document order) matching pred.
func find(n *node, pred func(*node) bool) *node {
	var out *node
	walk(n, func(x *node) bool {
		if out != nil {
			return false
		}
		if pred(x) {
			out = x
			return false
		}
		return true
	})
	return out
}

// findAll returns every node matching pred in document order.
func findAll(n *node, pred func(*node) bool) []*node {
	var out []*node
	walk(n, func(x *node) bool {
		if pred(x) {
			out = append(out, x)
		}
		return true
	})
	return out
}

// textContent concatenates the text of n and its descendants.
func textContent(n *node) string {
	var b strings.Builder
	var visit func(x *node)
	visit = func(x *node) {
		for _, it := range x.Items {
			if it.El != nil {
				visit(it.El)
			} else {
				b.WriteString(it.Text)
			}
		}
	}
	visit(n)
	return strings.TrimSpace(b.String())
}

// cloneWithout deep-copies n, omitting skip and its subtree.
func cloneWithout(n, skip *node) *node {
	if n == nil || n == skip {
		return nil
	}
	c := &node{Name: n.Name, Attrs: append([]xml.Attr(nil), n.Attrs...)}
	for _, it := range n.Items {
		if it.El == nil {
			c.Items = append(c.Items, item{Text: it.Text})
			continue
		}
		if cc := cloneWithout(it.El, skip); cc != nil {
			cc.Parent = c
			c.Items = append(c.Items, item{El: cc})
		}
	}
	return c
}

// idAttributes are the attribute names SAML uses to carry an element id.
var idAttributes = []string{"ID", "Id", "id"}

// elementID returns the id of n, if any.
func elementID(n *node) string {
	for _, a := range idAttributes {
		if v := attr(n, a); v != "" {
			return v
		}
	}
	return ""
}

// findElementByID returns the element whose ID/Id/id equals id.
func findElementByID(root *node, id string) *node {
	if id == "" {
		return nil
	}
	return find(root, func(n *node) bool { return elementID(n) == id })
}
