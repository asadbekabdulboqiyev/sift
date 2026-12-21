package saml

// c14n_test.go compares the canonicalizer against libxml2, the implementation
// xmlsec uses. testdata/assertion.exc-c14n.xml was produced with
// `xmllint --exc-c14n testdata/assertion.xml`; the inline goldens were produced
// the same way from the documents in each case.

import (
	"os"
	"strings"
	"testing"
)

func TestC14NMatchesLibxml2(t *testing.T) {
	cases := []struct {
		name string
		xml  string
		want string
	}{
		{
			name: "default namespace and undeclare",
			xml: `<root xmlns="urn:a" xmlns:x="urn:x">
  <child x:attr="1">
    <plain xmlns="">text &amp; more</plain>
    <x:other x:k="v">inner</x:other>
  </child>
</root>`,
			want: "<root xmlns=\"urn:a\">\n  <child xmlns:x=\"urn:x\" x:attr=\"1\">\n    <plain xmlns=\"\">text &amp; more</plain>\n    <x:other x:k=\"v\">inner</x:other>\n  </child>\n</root>",
		},
		{
			name: "attribute sorting and escaping",
			xml:  `<r xmlns:p="urn:p" b="2" a="1" p:z="z" p:a="a"><t>&lt;tag&gt; &amp; "q" 'a'</t><e x="q&quot;t&#9;tab&#10;nl&#13;cr"/></r>`,
			want: `<r xmlns:p="urn:p" a="1" b="2" p:a="a" p:z="z"><t>&lt;tag&gt; &amp; "q" 'a'</t><e x="q&quot;t&#x9;tab&#xA;nl&#xD;cr"></e></r>`,
		},
		{
			name: "comments and processing instructions are dropped",
			xml:  `<?xml version="1.0"?><a><!-- c --><?pi data?><b>t</b></a>`,
			want: `<a><b>t</b></a>`,
		},
		{
			name: "empty element is expanded",
			xml:  `<a><b/></a>`,
			want: `<a><b></b></a>`,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tree, err := parseXML([]byte(c.xml))
			if err != nil {
				t.Fatalf("parseXML: %v", err)
			}
			got, err := C14N(tree)
			if err != nil {
				t.Fatalf("C14N: %v", err)
			}
			if got != c.want {
				t.Fatalf("C14N mismatch\n got: %q\nwant: %q", got, c.want)
			}
		})
	}
}

func TestC14NAssertionMatchesLibxml2(t *testing.T) {
	raw, err := os.ReadFile("testdata/assertion.xml")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	want, err := os.ReadFile("testdata/assertion.exc-c14n.xml")
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	tree, err := parseXML(raw)
	if err != nil {
		t.Fatalf("parseXML: %v", err)
	}
	got, err := C14N(tree)
	if err != nil {
		t.Fatalf("C14N: %v", err)
	}
	// The golden file is LF in git, but a Windows checkout turns it into CRLF.
	// Canonical XML always uses LF, so normalize before comparing.
	wantNorm := strings.ReplaceAll(string(want), "\r\n", "\n")
	if got != wantNorm {
		t.Fatalf("C14N of the assertion differs from libxml2\n got: %q\nwant: %q", got, wantNorm)
	}
}

// TestC14NApexInheritsNamespaces is the property that makes canonicalizing a
// sub-element (SignedInfo) correct: prefixes declared on an ancestor are
// rendered at the apex when visibly utilized.
func TestC14NApexInheritsNamespaces(t *testing.T) {
	tree, err := parseXML([]byte(`<r xmlns:ds="urn:ds"><ds:Info ds:a="1"><ds:Value>x</ds:Value></ds:Info></r>`))
	if err != nil {
		t.Fatalf("parseXML: %v", err)
	}
	info := child(tree, "Info")
	got, err := C14N(info)
	if err != nil {
		t.Fatalf("C14N: %v", err)
	}
	want := `<ds:Info xmlns:ds="urn:ds" ds:a="1"><ds:Value>x</ds:Value></ds:Info>`
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestC14NRejectsUndeclaredPrefix(t *testing.T) {
	tree, err := parseXML([]byte(`<a><b:x>v</b:x></a>`))
	if err != nil {
		t.Fatalf("parseXML: %v", err)
	}
	if _, err := C14N(tree); err == nil {
		t.Fatal("undeclared prefix canonicalized without error")
	}
	if _, err := C14N(nil); err == nil {
		t.Fatal("nil node canonicalized without error")
	}
}
