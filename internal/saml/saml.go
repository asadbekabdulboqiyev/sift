package saml

// saml.go — the SAML 2.0 Service Provider surface: metadata, AuthnRequest and
// signed Response processing.
//
// Scope is deliberate: Sift is an SP, never an IdP. A response is accepted
// only when a signature made by a pinned IdP certificate covers the assertion
// Sift actually reads, all conditions (time window, audience, recipient,
// InResponseTo) hold, and the document contains exactly one assertion.
//
// Not implemented: artifact binding, encrypted assertions, logout. A
// deployment that needs them terminates SAML in a dedicated gateway.

import (
	"bytes"
	"compress/flate"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// maxResponseBytes bounds a decoded SAMLResponse.
const maxResponseBytes = 8 << 20

// Config describes the SP.
type Config struct {
	// EntityID is the SP entity id (the metadata entityID).
	EntityID string
	// ACSURL is the Assertion Consumer Service URL.
	ACSURL string
	// IDPCertificates are the pinned IdP signing certificates. At least one
	// is required.
	IDPCertificates []*x509.Certificate
	// ClockSkew tolerates clock drift (default 2 minutes).
	ClockSkew time.Duration
	// Now overrides the clock in tests.
	Now func() time.Time
	// GroupsAttribute names the attribute carrying group membership
	// (default "groups").
	GroupsAttribute string
}

func (c *Config) validate() error {
	switch {
	case strings.TrimSpace(c.EntityID) == "":
		return errors.New("saml: EntityID is required")
	case strings.TrimSpace(c.ACSURL) == "":
		return errors.New("saml: ACSURL is required")
	case len(c.IDPCertificates) == 0:
		return errors.New("saml: at least one IdP certificate is required")
	}
	if c.ClockSkew < 0 {
		return errors.New("saml: negative clock skew")
	}
	return nil
}

func (c *Config) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Config) skew() time.Duration {
	if c.ClockSkew == 0 {
		return 2 * time.Minute
	}
	return c.ClockSkew
}

func (c *Config) groupsAttribute() string {
	if c.GroupsAttribute == "" {
		return "groups"
	}
	return c.GroupsAttribute
}

// Assertion is the verified content Sift consumes.
type Assertion struct {
	ID                  string
	Issuer              string
	NameID              string
	NameIDFormat        string
	Groups              []string
	Attributes          map[string][]string
	SessionIndex        string
	NotBefore           time.Time
	NotOnOrAfter        time.Time
	Audience            string
	NotOnOrAfterSubject time.Time
}

// Metadata renders SP metadata (XML) for the IdP.
func (c *Config) Metadata() ([]byte, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="` + xmlAttr(c.EntityID) + `">` + "\n")
	b.WriteString(`  <md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` + "\n")
	b.WriteString(`    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>` + "\n")
	b.WriteString(`    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="` + xmlAttr(c.ACSURL) + `" index="0"/>` + "\n")
	b.WriteString(`  </md:SPSSODescriptor>` + "\n")
	b.WriteString(`</md:EntityDescriptor>` + "\n")
	return []byte(b.String()), nil
}

// AuthnRequest builds a Redirect-binding AuthnRequest for ssoURL. It returns
// the request id (to match InResponseTo later) and the full redirect URL.
func (c *Config) AuthnRequest(ssoURL, relayState string) (requestID, redirectURL string, err error) {
	if err := c.validate(); err != nil {
		return "", "", err
	}
	u, err := url.Parse(ssoURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", "", fmt.Errorf("saml: invalid SSO URL %q", ssoURL)
	}
	rawID := make([]byte, 20)
	if _, err := rand.Read(rawID); err != nil {
		return "", "", err
	}
	requestID = "_" + hex.EncodeToString(rawID)
	doc := fmt.Sprintf(`<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="%s" Version="2.0" IssueInstant="%s" Destination="%s" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" AssertionConsumerServiceURL="%s"><saml:Issuer>%s</saml:Issuer></samlp:AuthnRequest>`,
		xmlAttr(requestID), c.now().UTC().Format(time.RFC3339),
		xmlAttr(ssoURL), xmlAttr(c.ACSURL), xmlText(c.EntityID))

	var deflated bytes.Buffer
	fw, err := flate.NewWriter(&deflated, flate.BestCompression)
	if err != nil {
		return "", "", err
	}
	if _, err := fw.Write([]byte(doc)); err != nil {
		return "", "", err
	}
	if err := fw.Close(); err != nil {
		return "", "", err
	}
	q := u.Query()
	q.Set("SAMLRequest", base64.StdEncoding.EncodeToString(deflated.Bytes()))
	if relayState != "" {
		q.Set("RelayState", relayState)
	}
	u.RawQuery = q.Encode()
	return requestID, u.String(), nil
}

// InResponseTo returns the InResponseTo hint from a base64 SAMLResponse, or
// from the raw bytes when they are not base64. It is only a hint: it selects a
// pending request id, and the signed assertion must then carry the same value
// (ParseResponseXML checks it against the expected id). Nothing is trusted
// from it.
func InResponseTo(rawOrB64 string) (string, error) {
	raw := []byte(rawOrB64)
	if decoded, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(rawOrB64), "")); err == nil && len(decoded) > 0 {
		raw = decoded
	}
	if len(raw) > maxResponseBytes {
		return "", errors.New("saml: document too large")
	}
	root, err := parseXML(raw)
	if err != nil {
		return "", err
	}
	var hint string
	walk(root, func(n *node) bool {
		if n.Name.Local == "SubjectConfirmationData" {
			if v := attr(n, "InResponseTo"); v != "" {
				hint = v
				return false
			}
		}
		return true
	})
	return hint, nil
}

// ParseResponse decodes a base64 SAMLResponse and verifies it.
func (c *Config) ParseResponse(rawB64, expectedRequestID string) (*Assertion, error) {
	rawB64 = strings.Join(strings.Fields(rawB64), "")
	raw, err := base64.StdEncoding.DecodeString(rawB64)
	if err != nil {
		return nil, fmt.Errorf("saml: SAMLResponse is not valid base64: %w", err)
	}
	if len(raw) > maxResponseBytes {
		return nil, errors.New("saml: SAMLResponse too large")
	}
	return c.ParseResponseXML(raw, expectedRequestID)
}

// ParseResponseXML verifies a decoded SAML document and returns the assertion.
func (c *Config) ParseResponseXML(raw []byte, expectedRequestID string) (*Assertion, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	root, err := parseXML(raw)
	if err != nil {
		return nil, err
	}

	// Exactly one assertion in the whole document: with two, an attacker could
	// show Sift an unsigned one while the signature covers the other.
	assertions := findAll(root, func(n *node) bool { return n.Name.Local == "Assertion" })
	if len(assertions) != 1 {
		return nil, fmt.Errorf("saml: expected exactly one Assertion, found %d", len(assertions))
	}
	assertion := assertions[0]

	// A signature must cover the assertion Sift reads (directly, or through a
	// signed Response ancestor).
	if err := c.verifyCoveringSignature(root, assertion); err != nil {
		return nil, err
	}

	out, err := c.extract(assertion)
	if err != nil {
		return nil, err
	}
	if err := c.checkConditions(assertion, out, expectedRequestID); err != nil {
		return nil, err
	}
	return out, nil
}

// verifyCoveringSignature finds a signature on the assertion or on the
// response and requires its References to resolve to the assertion or an
// ancestor of it (never to a detached copy).
func (c *Config) verifyCoveringSignature(root, assertion *node) error {
	type candidate struct {
		holder *node
		sig    *node
	}
	var candidates []candidate
	if sig := child(assertion, "Signature"); sig != nil {
		candidates = append(candidates, candidate{assertion, sig})
	}
	if root != assertion {
		if sig := child(root, "Signature"); sig != nil {
			candidates = append(candidates, candidate{root, sig})
		}
	}
	if len(candidates) == 0 {
		return errors.New("saml: neither the Assertion nor the Response is signed")
	}
	var lastErr error
	for _, cand := range candidates {
		_, err := verifySignature(root, cand.sig, c.IDPCertificates)
		if err != nil {
			lastErr = err
			continue
		}
		// Every Reference must cover the assertion we read or an ancestor.
		if err := referencesCover(root, cand.sig, assertion); err != nil {
			lastErr = err
			continue
		}
		return nil
	}
	return fmt.Errorf("saml: no valid covering signature: %w", lastErr)
}

// referencesCover checks that each Reference target is assertion or one of its
// ancestors.
func referencesCover(root, sig, assertion *node) error {
	refs := findAll(sig, func(n *node) bool { return n.Name.Local == "Reference" })
	if len(refs) == 0 {
		return errors.New("saml: signature has no Reference")
	}
	isAncestorOrSelf := func(n *node) bool {
		for a := assertion; a != nil; a = a.Parent {
			if a == n {
				return true
			}
		}
		return false
	}
	for _, ref := range refs {
		uri := attr(ref, "URI")
		var target *node
		if uri == "" {
			target = root
		} else if strings.HasPrefix(uri, "#") {
			target = findElementByID(root, uri[1:])
		}
		if target == nil || !isAncestorOrSelf(target) {
			return fmt.Errorf("saml: signature Reference %q does not cover the assertion", uri)
		}
	}
	return nil
}

// extract reads NameID, attributes and issuer from a verified assertion.
func (c *Config) extract(assertion *node) (*Assertion, error) {
	out := &Assertion{ID: elementID(assertion), Attributes: map[string][]string{}}
	if issuer := child(assertion, "Issuer"); issuer != nil {
		out.Issuer = textContent(issuer)
	}
	if nameID := child(child(assertion, "Subject"), "NameID"); nameID != nil {
		out.NameID = textContent(nameID)
		out.NameIDFormat = attr(nameID, "Format")
	}
	if sc := child(child(assertion, "Subject"), "SubjectConfirmation"); sc != nil {
		if scd := child(sc, "SubjectConfirmationData"); scd != nil {
			if v := attr(scd, "NotOnOrAfter"); v != "" {
				if ts, err := time.Parse(time.RFC3339, v); err == nil {
					out.NotOnOrAfterSubject = ts
				} else {
					return nil, fmt.Errorf("saml: bad SubjectConfirmationData NotOnOrAfter %q", v)
				}
			}
		}
	}
	for _, a := range childrenNamed(child(assertion, "AttributeStatement"), "Attribute") {
		name := attr(a, "Name")
		if name == "" {
			continue
		}
		for _, v := range childrenNamed(a, "AttributeValue") {
			out.Attributes[name] = append(out.Attributes[name], textContent(v))
		}
	}
	out.Groups = out.Attributes[c.groupsAttribute()]
	if id := attr(child(assertion, "AuthnStatement"), "SessionIndex"); id != "" {
		out.SessionIndex = id
	}
	if conds := child(assertion, "Conditions"); conds != nil {
		if v := attr(conds, "NotBefore"); v != "" {
			ts, err := time.Parse(time.RFC3339, v)
			if err != nil {
				return nil, fmt.Errorf("saml: bad Conditions NotBefore %q", v)
			}
			out.NotBefore = ts
		}
		if v := attr(conds, "NotOnOrAfter"); v != "" {
			ts, err := time.Parse(time.RFC3339, v)
			if err != nil {
				return nil, fmt.Errorf("saml: bad Conditions NotOnOrAfter %q", v)
			}
			out.NotOnOrAfter = ts
		}
		if ar := child(conds, "AudienceRestriction"); ar != nil {
			if aud := child(ar, "Audience"); aud != nil {
				out.Audience = textContent(aud)
			}
		}
	}
	if out.NameID == "" {
		return nil, errors.New("saml: assertion has no Subject/NameID")
	}
	return out, nil
}

// checkConditions validates the time window, audience, recipient and
// InResponseTo against the request Sift sent.
func (c *Config) checkConditions(assertion *node, out *Assertion, expectedRequestID string) error {
	now := c.now()
	skew := c.skew()

	if !out.NotBefore.IsZero() && now.Add(skew).Before(out.NotBefore) {
		return fmt.Errorf("saml: assertion is not valid yet (NotBefore %s)", out.NotBefore)
	}
	if !out.NotOnOrAfter.IsZero() && !now.Add(-skew).Before(out.NotOnOrAfter) {
		return fmt.Errorf("saml: assertion expired (NotOnOrAfter %s)", out.NotOnOrAfter)
	}
	if !out.NotOnOrAfterSubject.IsZero() && !now.Add(-skew).Before(out.NotOnOrAfterSubject) {
		return fmt.Errorf("saml: subject confirmation expired (NotOnOrAfter %s)", out.NotOnOrAfterSubject)
	}
	// Audience is required: an assertion addressed to someone else must not be
	// replayable here.
	if out.Audience == "" {
		return errors.New("saml: assertion has no AudienceRestriction")
	}
	if out.Audience != c.EntityID {
		return fmt.Errorf("saml: assertion audience %q is not this SP (%q)", out.Audience, c.EntityID)
	}

	subject := child(assertion, "Subject")
	sc := child(subject, "SubjectConfirmation")
	scd := child(sc, "SubjectConfirmationData")
	if scd != nil {
		if v := attr(scd, "Recipient"); v != "" && v != c.ACSURL {
			return fmt.Errorf("saml: assertion recipient %q is not the ACS URL", v)
		}
		if expectedRequestID != "" {
			if v := attr(scd, "InResponseTo"); v != expectedRequestID {
				return fmt.Errorf("saml: InResponseTo %q does not match the request %q", v, expectedRequestID)
			}
		}
	} else if expectedRequestID != "" {
		return errors.New("saml: assertion carries no SubjectConfirmationData to match the request id")
	}
	return nil
}

// xmlAttr escapes an attribute value.
func xmlAttr(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return strings.ReplaceAll(strings.ReplaceAll(b.String(), `"`, "&quot;"), "'", "&apos;")
}

// xmlText escapes element text.
func xmlText(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}
