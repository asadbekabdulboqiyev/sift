package soap

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	// MaxBodyBytes bounds how much of a response body is read.
	MaxBodyBytes = 1 << 20 // 1 MiB

	defaultTimeout = 10 * time.Second

	xxeMarker     = "SIFT-XXE-MARKER-7f3c9a"
	xxeSystemURI  = "file:///nonexistent-sift-xxe-marker"
	xmlInjectMark = "SIFT-XML-INJECT-9d2e1b"
)

// Severity levels for findings.
const (
	SeverityHigh   = "high"
	SeverityMedium = "medium"
	SeverityLow    = "low"
	SeverityInfo   = "info"
)

// Check is a structured security check result.
type Check struct {
	Name        string `json:"name"`
	Severity    string `json:"severity"`
	Result      bool   `json:"result"` // true = vulnerability/finding detected
	Evidence    string `json:"evidence,omitempty"`
	Remediation string `json:"remediation,omitempty"`
	// Details carries optional machine-friendly context.
	Details map[string]string `json:"details,omitempty"`
}

// Doer performs an HTTP request. It is injectable so tests never touch the
// network. *http.Client satisfies this interface.
type Doer interface {
	Do(*http.Request) (*http.Response, error)
}

// ScanConfig configures a SOAP security scan.
type ScanConfig struct {
	// Endpoint is the SOAP endpoint URL.
	Endpoint string
	// Operation is the operation to target. If Name is empty, "Probe" is used.
	Operation Operation
	// SOAPVersion is "1.1" or "1.2". Defaults to operation version / 1.1.
	SOAPVersion string
	// Timeout per request.
	Timeout time.Duration
	// MaxBody bounds response reads. Defaults to MaxBodyBytes.
	MaxBody int64
	// AuthHeader is the header name used for the authenticated baseline in
	// the auth-bypass check. Defaults to "Authorization".
	AuthHeader string
	// AuthValue is the legitimate credential value for the baseline request.
	AuthValue string
	// ExtraHeaders are added to every request (e.g. SOAPAction overrides).
	ExtraHeaders map[string]string
	// Params are baseline operation parameters.
	Params map[string]string
}

func (c *ScanConfig) withDefaults() ScanConfig {
	out := *c
	if strings.TrimSpace(out.Operation.Name) == "" {
		out.Operation.Name = "Probe"
	}
	if out.Timeout <= 0 {
		out.Timeout = defaultTimeout
	}
	if out.MaxBody <= 0 {
		out.MaxBody = MaxBodyBytes
	}
	if strings.TrimSpace(out.AuthHeader) == "" {
		out.AuthHeader = "Authorization"
	}
	if out.AuthValue == "" {
		out.AuthValue = "Bearer sift-legit-token"
	}
	if out.Params == nil {
		out.Params = map[string]string{}
	}
	if out.SOAPVersion == "" {
		out.SOAPVersion = out.Operation.SOAPVersion
	}
	return out
}

// Scan runs all SOAP security checks against the configured endpoint.
func Scan(ctx context.Context, doer Doer, cfg ScanConfig) ([]Check, error) {
	if doer == nil {
		return nil, errors.New("soap: nil doer")
	}
	cfg = cfg.withDefaults()
	if strings.TrimSpace(cfg.Endpoint) == "" {
		return nil, errors.New("soap: endpoint is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	var checks []Check
	checks = append(checks, checkXXE(ctx, doer, cfg))
	checks = append(checks, checkXMLInjection(ctx, doer, cfg))
	checks = append(checks, checkAuthBypass(ctx, doer, cfg))
	return checks, nil
}

func checkXXE(ctx context.Context, doer Doer, cfg ScanConfig) Check {
	c := Check{
		Name:     "soap_xxe",
		Severity: SeverityHigh,
		Remediation: "Disable DTD processing and external entity resolution in the XML parser. " +
			"Use a hardened parser configuration (e.g. disallow DOCTYPE, disable resolve_entities). " +
			"Reject requests containing DOCTYPE declarations.",
		Details: map[string]string{"marker": xxeMarker},
	}

	// Use an internal entity (no network fetch). If the server expands it,
	// the marker appears in the response/echo/error. We also include an
	// external entity pointing to a non-existent local file as a canary name
	// (never fetched by us); expansion would be visible if server reflects it.
	body := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>`+
		`<!DOCTYPE foo [<!ENTITY xxe "%s"> <!ENTITY ext SYSTEM "%s">]>`+
		`<soap:Envelope xmlns:soap="%s">`+
		`<soap:Body><%s><probe>&xxe;</probe><ext>&ext;</ext></%s></soap:Body>`+
		`</soap:Envelope>`,
		xxeMarker, xxeSystemURI, envelopeNS(cfg.SOAPVersion), safeOpName(cfg.Operation.Name), safeOpName(cfg.Operation.Name))

	resp, raw, err := sendRaw(ctx, doer, cfg, body, map[string]string{cfg.AuthHeader: cfg.AuthValue})
	if err != nil {
		c.Evidence = "request error: " + err.Error()
		c.Result = false
		return c
	}
	c.Details["status"] = fmt.Sprintf("%d", resp.StatusCode)

	lower := strings.ToLower(string(raw))
	// Positive signal: the internal entity value was expanded/reflected.
	if strings.Contains(string(raw), xxeMarker) {
		c.Result = true
		c.Evidence = fmt.Sprintf("entity marker %q was expanded/reflected in HTTP %d response", xxeMarker, resp.StatusCode)
		return c
	}
	// Also flag if the parser echoed back the entity in a way that indicates
	// processing (e.g. resolver error mentioning our marker URI) — but only
	// when the marker/URI appears as a value, not just as our sent payload.
	// Since we sent the URI, only flag on explicit "file:///nonexistent-sift-xxe-marker"
	// appearing in a context that suggests resolution attempt is tricky; we
	// conservatively do NOT flag mere echo of request. The internal marker
	// check above is the definitive signal.
	_ = lower
	c.Result = false
	c.Evidence = fmt.Sprintf("no entity expansion detected (HTTP %d)", resp.StatusCode)
	return c
}

func checkXMLInjection(ctx context.Context, doer Doer, cfg ScanConfig) Check {
	c := Check{
		Name:     "soap_xml_injection",
		Severity: SeverityHigh,
		Remediation: "Parse and validate XML strictly; never concatenate user input into XML. " +
			"Encode all user-supplied values and use a schema-validated XML binding. " +
			"Reject unexpected elements in the request body.",
		Details: map[string]string{"marker": xmlInjectMark},
	}

	// Pick a param name. If none, use "value".
	paramName := "value"
	for k := range cfg.Params {
		if strings.TrimSpace(k) != "" {
			paramName = k
			break
		}
	}
	if len(cfg.Operation.MessageParts) > 0 {
		for _, p := range cfg.Operation.MessageParts {
			if p.Name != "" {
				paramName = p.Name
				break
			}
			if ln := localName(p.Element); ln != "" {
				paramName = ln
				break
			}
		}
	}

	// The payload attempts to break out of the current element and inject a
	// sibling element. A vulnerable echo/concat parser will surface the marker.
	injected := fmt.Sprintf(`</%s><injected>%s</injected><%s>`, paramName, xmlInjectMark, paramName)
	params := map[string]string{paramName: injected}
	// preserve other baseline params
	for k, v := range cfg.Params {
		if k == paramName {
			continue
		}
		params[k] = v
	}

	// Build the envelope manually so the injection payload is NOT XML-escaped.
	// This simulates a client that sends malformed/user-controlled XML.
	env := buildRawEnvelope(cfg, paramName, injected)

	resp, raw, err := sendBytes(ctx, doer, cfg, []byte(env), map[string]string{cfg.AuthHeader: cfg.AuthValue})
	if err != nil {
		c.Evidence = "request error: " + err.Error()
		return c
	}
	c.Details["status"] = fmt.Sprintf("%d", resp.StatusCode)

	body := string(raw)
	// Detection: the injected marker appears as an element value in response,
	// indicating the breakout survived (echoed unescaped / parsed as structure).
	// We look for the marker string and the injected tag name near it.
	if strings.Contains(body, xmlInjectMark) && strings.Contains(strings.ToLower(body), "<injected") {
		// Confirm it's not just our own request reflected verbatim as escaped text
		// by checking the raw angle brackets around injected are present.
		if strings.Contains(body, "<injected>"+xmlInjectMark+"</injected>") || strings.Contains(body, "<injected>"+xmlInjectMark) {
			c.Result = true
			c.Evidence = fmt.Sprintf("injected XML element with marker %q survived in HTTP %d response", xmlInjectMark, resp.StatusCode)
			return c
		}
	}
	// Also detect if marker present unescaped but tag name varies in case/namespace.
	if strings.Contains(body, xmlInjectMark) && !strings.Contains(body, "&lt;injected&gt;") && strings.Contains(body, "<injected") {
		c.Result = true
		c.Evidence = fmt.Sprintf("injected marker %q present in HTTP %d response with unescaped injected element", xmlInjectMark, resp.StatusCode)
		return c
	}

	c.Result = false
	c.Evidence = fmt.Sprintf("no XML injection marker reflected as structure (HTTP %d)", resp.StatusCode)
	return c
}

func checkAuthBypass(ctx context.Context, doer Doer, cfg ScanConfig) Check {
	c := Check{
		Name:     "soap_auth_bypass",
		Severity: SeverityHigh,
		Remediation: "Enforce authentication and authorization on every operation. " +
			"Validate credentials/tokens before processing the SOAP body and return 401/403 for missing or invalid auth. " +
			"Do not treat missing SOAPAction/Authorization as anonymous success.",
		Details: map[string]string{},
	}

	// Baseline: authenticated request.
	authHeaders := map[string]string{cfg.AuthHeader: cfg.AuthValue}
	if cfg.SOAPVersion != "1.2" {
		authHeaders["SOAPAction"] = ActionHeader(cfg.Operation, cfg.SOAPVersion)
	}
	baseResp, baseBody, err := sendOperation(ctx, doer, cfg, cfg.Params, authHeaders)
	if err != nil {
		c.Evidence = "baseline request error: " + err.Error()
		return c
	}
	c.Details["baseline_status"] = fmt.Sprintf("%d", baseResp.StatusCode)

	// If baseline itself is not a success-ish response, we cannot assert bypass.
	if baseResp.StatusCode >= 400 {
		c.Result = false
		c.Evidence = fmt.Sprintf("baseline authenticated request returned HTTP %d; cannot confirm bypass", baseResp.StatusCode)
		return c
	}

	// Variant A: no auth header at all.
	noAuthHeaders := map[string]string{}
	if cfg.SOAPVersion != "1.2" {
		// Preserve SOAPAction to isolate auth (not SOAPAction) as the variable.
		noAuthHeaders["SOAPAction"] = ActionHeader(cfg.Operation, cfg.SOAPVersion)
	}
	noAuthResp, noAuthBody, err := sendOperation(ctx, doer, cfg, cfg.Params, noAuthHeaders)
	if err != nil {
		c.Evidence = "unauthenticated request error: " + err.Error()
		return c
	}
	c.Details["noauth_status"] = fmt.Sprintf("%d", noAuthResp.StatusCode)

	// Variant B: empty auth header value (and no SOAPAction).
	emptyHeaders := map[string]string{cfg.AuthHeader: ""}
	emptyResp, emptyBody, err := sendOperation(ctx, doer, cfg, cfg.Params, emptyHeaders)
	if err != nil {
		// non-fatal; report variant A only
		c.Details["empty_error"] = err.Error()
	}

	equivNoAuth := responsesEquivalent(baseResp.StatusCode, baseBody, noAuthResp.StatusCode, noAuthBody)
	equivEmpty := false
	if err == nil {
		c.Details["empty_status"] = fmt.Sprintf("%d", emptyResp.StatusCode)
		equivEmpty = responsesEquivalent(baseResp.StatusCode, baseBody, emptyResp.StatusCode, emptyBody)
	}

	switch {
	case equivNoAuth && equivEmpty:
		c.Result = true
		c.Evidence = fmt.Sprintf("unauthenticated and empty-auth requests returned equivalent responses to authenticated baseline (HTTP %d)", baseResp.StatusCode)
	case equivNoAuth:
		c.Result = true
		c.Evidence = fmt.Sprintf("request without %s returned equivalent response to authenticated baseline (HTTP %d)", cfg.AuthHeader, baseResp.StatusCode)
	case equivEmpty:
		c.Result = true
		c.Evidence = fmt.Sprintf("request with empty %s returned equivalent response to authenticated baseline (HTTP %d)", cfg.AuthHeader, baseResp.StatusCode)
	default:
		c.Result = false
		c.Evidence = fmt.Sprintf("unauthenticated responses differed from baseline (baseline=%d noauth=%d)", baseResp.StatusCode, noAuthResp.StatusCode)
	}
	return c
}

func responsesEquivalent(statusA int, bodyA []byte, statusB int, bodyB []byte) bool {
	if statusA != statusB {
		return false
	}
	// Both must be successful-ish to count as bypass.
	if statusA >= 400 {
		return false
	}
	return normalizeBody(bodyA) == normalizeBody(bodyB)
}

func normalizeBody(b []byte) string {
	// Trim, collapse whitespace, lower-case for a conservative equivalence check.
	s := strings.TrimSpace(string(b))
	// Collapse all whitespace runs.
	fields := strings.Fields(s)
	return strings.ToLower(strings.Join(fields, " "))
}

func sendOperation(ctx context.Context, doer Doer, cfg ScanConfig, params map[string]string, headers map[string]string) (*http.Response, []byte, error) {
	env, err := Envelope(cfg.Operation, params, cfg.SOAPVersion)
	if err != nil {
		return nil, nil, err
	}
	return sendBytes(ctx, doer, cfg, env, headers)
}

func sendBytes(ctx context.Context, doer Doer, cfg ScanConfig, body []byte, extra map[string]string) (*http.Response, []byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, cfg.Endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	action := ActionHeader(cfg.Operation, cfg.SOAPVersion)
	req.Header.Set("Content-Type", ContentTypeForVersion(cfg.SOAPVersion, action))
	if action != "" {
		req.Header.Set("SOAPAction", action)
	}
	for k, v := range cfg.ExtraHeaders {
		req.Header.Set(k, v)
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}

	resp, err := doer.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := readBounded(resp.Body, cfg.MaxBody)
	if err != nil {
		return resp, raw, err
	}
	return resp, raw, nil
}

func sendRaw(ctx context.Context, doer Doer, cfg ScanConfig, body string, extra map[string]string) (*http.Response, []byte, error) {
	return sendBytes(ctx, doer, cfg, []byte(body), extra)
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	if limit <= 0 {
		limit = MaxBodyBytes
	}
	lr := &io.LimitedReader{R: r, N: limit + 1}
	b, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return b[:limit], nil
	}
	return b, nil
}

func envelopeNS(version string) string {
	if normalizeVersion(version) == "1.2" {
		return NamespaceSOAP12
	}
	return NamespaceSOAP11
}

func safeOpName(name string) string {
	name = strings.TrimSpace(localName(name))
	if name == "" || !isSafeXMLName(name) {
		return "Probe"
	}
	return name
}

// buildRawEnvelope constructs a SOAP envelope without escaping the param value,
// used by the XML injection check to simulate a malicious/malformed client.
func buildRawEnvelope(cfg ScanConfig, paramName, rawValue string) string {
	ns := envelopeNS(cfg.SOAPVersion)
	op := safeOpName(cfg.Operation.Name)
	pn := strings.TrimSpace(localName(paramName))
	if pn == "" || !isSafeXMLName(pn) {
		pn = "value"
	}
	return xml.Header +
		`<soap:Envelope xmlns:soap="` + ns + `">` +
		`<soap:Body>` +
		`<` + op + `>` +
		`<` + pn + `>` + rawValue + `</` + pn + `>` +
		`</` + op + `>` +
		`</soap:Body></soap:Envelope>`
}
