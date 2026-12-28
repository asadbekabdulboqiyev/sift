package saml

import (
	"bytes"
	"compress/flate"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func testConfig(t *testing.T) *Config {
	t.Helper()
	return &Config{
		EntityID:        "https://sp.example",
		ACSURL:          "https://sp.example/acs",
		IDPCertificates: []*x509.Certificate{loadTestCert(t)},
		Now:             func() time.Time { return time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC) },
	}
}

func signedRaw(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/signed-assertion.xml")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	return raw
}

func TestParseResponseXMLValid(t *testing.T) {
	cfg := testConfig(t)
	out, err := cfg.ParseResponseXML(signedRaw(t), "_req1")
	if err != nil {
		t.Fatalf("ParseResponseXML: %v", err)
	}
	if out.NameID != "alice@example.com" || out.Issuer != "https://idp.example" {
		t.Fatalf("assertion = %+v", out)
	}
	if len(out.Groups) != 1 || out.Groups[0] != "admins" {
		t.Fatalf("groups = %v", out.Groups)
	}
	if out.Audience != "https://sp.example" || out.ID != "_a1" {
		t.Fatalf("audience/id = %q/%q", out.Audience, out.ID)
	}

	// Base64 form, as an HTTP POST delivers it.
	b64 := base64.StdEncoding.EncodeToString(signedRaw(t))
	if _, err := cfg.ParseResponse(b64, "_req1"); err != nil {
		t.Fatalf("ParseResponse: %v", err)
	}
	if _, err := cfg.ParseResponse("not-base64!!", ""); err == nil {
		t.Fatal("invalid base64 accepted")
	}
}

// TestParseResponseWrappedInResponse covers the Response root path: the
// signature lives on the assertion, the wrapper is unsigned.
func TestParseResponseWrappedInResponse(t *testing.T) {
	cfg := testConfig(t)
	wrapped := []byte(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_r1" Version="2.0">` +
		string(signedRaw(t)) + `</samlp:Response>`)
	if _, err := cfg.ParseResponseXML(wrapped, "_req1"); err != nil {
		t.Fatalf("ParseResponseXML: %v", err)
	}
}

func TestParseResponseXMLRejects(t *testing.T) {
	raw := signedRaw(t)
	cases := []struct {
		name string
		cfg  func(*Config)
		doc  []byte
		req  string
	}{
		{name: "expired", cfg: func(c *Config) { c.Now = func() time.Time { return time.Date(2037, 1, 1, 0, 0, 0, 0, time.UTC) } }},
		{name: "not yet valid", cfg: func(c *Config) { c.Now = func() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) } }},
		{name: "wrong audience", cfg: func(c *Config) { c.EntityID = "https://other.example" }},
		{name: "wrong recipient", cfg: func(c *Config) { c.ACSURL = "https://other.example/acs" }},
		{name: "wrong in-response-to", req: "_other"},
		{name: "missing request id in assertion", req: "_other", doc: raw},
		{name: "unsigned assertion", doc: mustRead(t, "testdata/assertion.xml")},
		{name: "no pinned certs", cfg: func(c *Config) { c.IDPCertificates = nil }},
		{name: "garbage xml", doc: []byte("<<<")},
		{name: "no assertion", doc: []byte(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="x"/>`)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := testConfig(t)
			if c.cfg != nil {
				c.cfg(cfg)
			}
			doc := raw
			if c.doc != nil {
				doc = c.doc
			}
			req := "_req1"
			if c.req != "" {
				req = c.req
			}
			if _, err := cfg.ParseResponseXML(doc, req); err == nil {
				t.Fatal("accepted an invalid response")
			}
		})
	}
}

// TestParseResponseXMLRejectsTwoAssertions is the anti-wrapping rule: one
// signed and one injected assertion is refused.
func TestParseResponseXMLRejectsTwoAssertions(t *testing.T) {
	cfg := testConfig(t)
	raw := string(signedRaw(t))
	doc := []byte(raw + `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_evil" Version="2.0"><saml:Subject><saml:NameID>mallory</saml:NameID></saml:Subject></saml:Assertion>`)
	if _, err := cfg.ParseResponseXML(doc, "_req1"); err == nil {
		t.Fatal("a document with two assertions was accepted")
	}
}

// TestReferencesCover checks the XSW guard directly: a signature whose
// Reference resolves to a node outside the assertion's ancestor chain is
// refused even though the digest verifies.
func TestReferencesCover(t *testing.T) {
	root, sig := loadSigned(t)
	assertion := find(root, func(n *node) bool { return n.Name.Local == "Assertion" })
	if err := referencesCover(root, sig, assertion); err != nil {
		t.Fatalf("referencesCover on the genuine document: %v", err)
	}
	// A second, unsigned assertion the signature does not cover: the reference
	// to _a1 must not be accepted as covering it.
	otherDoc, err := parseXML(mustRead(t, "testdata/assertion.xml"))
	if err != nil {
		t.Fatalf("parseXML: %v", err)
	}
	for i := range otherDoc.Attrs {
		if otherDoc.Attrs[i].Name.Local == "ID" {
			otherDoc.Attrs[i].Value = "_evil"
		}
	}
	root.Items = append(root.Items, item{El: otherDoc})
	if err := referencesCover(root, sig, otherDoc); err == nil {
		t.Fatal("a reference outside the consumed element's chain was accepted")
	}
}

func TestMetadata(t *testing.T) {
	cfg := testConfig(t)
	raw, err := cfg.Metadata()
	if err != nil {
		t.Fatalf("Metadata: %v", err)
	}
	doc, err := parseXML(raw)
	if err != nil {
		t.Fatalf("metadata is not well-formed XML: %v", err)
	}
	if doc.Name.Local != "EntityDescriptor" || attr(doc, "entityID") != cfg.EntityID {
		t.Fatalf("metadata root = %+v", doc)
	}
	acs := find(doc, func(n *node) bool { return n.Name.Local == "AssertionConsumerService" })
	if acs == nil || attr(acs, "Location") != cfg.ACSURL {
		t.Fatalf("ACS = %+v", acs)
	}
	bad := testConfig(t)
	bad.ACSURL = ""
	if _, err := bad.Metadata(); err == nil {
		t.Fatal("metadata without ACS URL succeeded")
	}
}

func TestAuthnRequest(t *testing.T) {
	cfg := testConfig(t)
	id, redirect, err := cfg.AuthnRequest("https://idp.example/sso", "state-1")
	if err != nil {
		t.Fatalf("AuthnRequest: %v", err)
	}
	u, err := url.Parse(redirect)
	if err != nil {
		t.Fatalf("redirect is not a URL: %v", err)
	}
	if u.Query().Get("RelayState") != "state-1" {
		t.Fatal("relay state missing")
	}
	compressed, err := base64.StdEncoding.DecodeString(u.Query().Get("SAMLRequest"))
	if err != nil {
		t.Fatalf("SAMLRequest is not base64: %v", err)
	}
	fr := flate.NewReader(bytes.NewReader(compressed))
	defer fr.Close()
	doc, err := io.ReadAll(io.LimitReader(fr, 1<<20))
	if err != nil {
		t.Fatalf("inflate: %v", err)
	}
	root, err := parseXML(doc)
	if err != nil {
		t.Fatalf("AuthnRequest is not well-formed: %v", err)
	}
	if root.Name.Local != "AuthnRequest" || attr(root, "ID") != id {
		t.Fatalf("AuthnRequest root = %+v (id %q)", root, id)
	}
	if attr(root, "Destination") != "https://idp.example/sso" || attr(root, "AssertionConsumerServiceURL") != cfg.ACSURL {
		t.Fatal("AuthnRequest attributes are wrong")
	}
	if issuer := child(root, "Issuer"); textContent(issuer) != cfg.EntityID {
		t.Fatal("AuthnRequest issuer is wrong")
	}
	// A new request always gets a new id.
	id2, _, err := cfg.AuthnRequest("https://idp.example/sso", "")
	if err != nil {
		t.Fatalf("AuthnRequest: %v", err)
	}
	if id == id2 {
		t.Fatal("request id was reused")
	}
	if _, _, err := cfg.AuthnRequest("not a url", ""); err == nil {
		t.Fatal("invalid SSO URL accepted")
	}
	if !strings.HasPrefix(id, "_") {
		t.Fatalf("request id %q is not a SAML NCName", id)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return raw
}
