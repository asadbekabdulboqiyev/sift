// Package templates implements Nuclei-style YAML detection templates for
// Sift: declarative request+matcher definitions an operator can audit,
// version and share, evaluated through the same authorization Guard as
// every other probe (audit competitive-parity item, 2026-12-08 — the
// scanner previously had only hardcoded checks plus a static CVE
// signature DB).
//
// Template format (subset, deliberately small):
//
//	id: example-missing-security-header
//	info:
//	  name: Missing security header
//	  severity: medium          # critical|high|medium|low|info
//	  description: ...
//	  cwe: CWE-693               # optional
//	  remediation: ...           # optional
//	  tags: [headers]            # optional
//	requests:
//	  - method: GET              # optional, default GET
//	    path: /health            # absolute URL or path resolved vs target
//	    headers: {X-Probe: "1"}  # optional
//	    body: "..."              # optional
//	    condition: and           # optional: and (default) | or
//	    matchers:
//	      - type: status
//	        status: [200]
//	      - type: word
//	        words: ["strict-transport-security"]  # any word present
//	        negative: true       # invert this matcher
//	      - type: regex
//	        regex: ["(?i)server:.*apache"]
//	      - type: size
//	        size: [512]              # exact byte length of the selected part
//	// Matchers accept part: header|body|all (default all; size defaults
//	// to body) and case-insensitive: true for word/regex matching.
//
// Word/regex matchers test the response body plus a "Name: value" header
// dump, mirroring Nuclei's part-less default. Extractors (regex) capture
// values into {{name}} variables for later requests in the same template
// (request chaining); unresolved variables are errors, never literal
// braces on the wire. Every request goes through the caller's Guard
// (scope, rate, budget, dial control, dry-run), so a template can never
// widen what the operator authorized.
package templates

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/antchfx/xpath"
	"gopkg.in/yaml.v3"
)

// Info is template metadata.
type Info struct {
	Name        string   `yaml:"name"`
	Severity    string   `yaml:"severity"`
	Description string   `yaml:"description,omitempty"`
	CWE         string   `yaml:"cwe,omitempty"`
	Remediation string   `yaml:"remediation,omitempty"`
	Tags        []string `yaml:"tags,omitempty"`
}

// Matcher is one assertion over a response. Exactly the fields for its
// Type are consulted; others are ignored with a validation warning-free
// pass (unknown types are rejected at load).
type Matcher struct {
	Type   string   `yaml:"type"` // status | word | regex | size | binary
	Status []int    `yaml:"status,omitempty"`
	Words  []string `yaml:"words,omitempty"`
	Regex  []string `yaml:"regex,omitempty"`
	Size   []int    `yaml:"size,omitempty"`
	// Binary holds hex- or base64-encoded byte patterns (Nuclei parity);
	// decoded once at validation into compiledBytes.
	Binary []string `yaml:"binary,omitempty"`
	// DSL holds Nuclei-style DSL expressions (subset evaluator in
	// dsl.go); parsed once at validation into compiledDSL.
	DSL []string `yaml:"dsl,omitempty"`
	// XPath lists XPath expressions for type:xpath matchers, evaluated over
	// the selected part parsed as HTML; any non-empty result matches.
	XPath []string `yaml:"xpath,omitempty"`
	// Part selects what word/regex/size matchers test: header (canonical
	// "Name: value" dump), body, or all (default: dump + body, the
	// historical combined haystack). Nuclei parity.
	Part     string `yaml:"part,omitempty"`
	Negative bool   `yaml:"negative,omitempty"`
	// CaseInsensitive folds case for word matching and compiles regex
	// matchers with (?i). Header-name probes need it: the header dump uses
	// canonical casing ("Content-Security-Policy"), so a case-sensitive
	// lowercase word would never match a present header and a negated
	// "missing header" matcher would fire on healthy targets.
	CaseInsensitive bool `yaml:"case-insensitive,omitempty"`

	compiled      []*regexp.Regexp `yaml:"-"`
	compiledBytes [][]byte         `yaml:"-"`
	compiledDSL   []*dslNode       `yaml:"-"`
}

// Extractor captures a value from a response into a named variable for
// use by later requests in the same template ({{name}} substitution in
// path/headers/body), Nuclei-style request chaining.
type Extractor struct {
	Type  string `yaml:"type"` // regex (only supported kind for now)
	Name  string `yaml:"name"`
	Regex string `yaml:"regex"`
	// Group selects the numbered capture group (Nuclei parity); 0 means
	// group 1 when the pattern has one, else the whole match.
	Group int `yaml:"group,omitempty"`
	// CaseInsensitive compiles the extractor regex with (?i), mirroring
	// Nuclei's extractor option.
	CaseInsensitive bool `yaml:"case-insensitive,omitempty"`
	// Part scopes extraction to header/body/all (default: all for regex,
	// body for json — Nuclei's defaults).
	Part string `yaml:"part,omitempty"`
	// JSON lists dot-paths for type:json extractors (gjson-subset
	// navigation implemented in runner.go).
	JSON []string `yaml:"json,omitempty"`
	// DSL lists expressions for type:dsl extractors, evaluated over the
	// response environment (dsl.go); the first successful result becomes
	// the variable value.
	DSL []string `yaml:"dsl,omitempty"`
	// KVal lists key names for type:kval extractors (Nuclei parity): the
	// first "key: value" / "key=value" line in the selected part whose key
	// matches case-insensitively supplies the variable value.
	KVal []string `yaml:"kval,omitempty"`
	// XPath lists XPath expressions for type:xpath extractors, evaluated over
	// the selected part parsed as HTML; the first non-empty result wins.
	XPath []string `yaml:"xpath,omitempty"`

	compiledDSL []*dslNode `yaml:"-"`

	compiled *regexp.Regexp `yaml:"-"`
}

// TCPInput is one step a tcp probe performs, in order: write Data (empty =
// read only), then read up to Read bytes (0 = the probe's remaining budget).
// Hex inputs are decoded after variable substitution. Name stores that read's
// response as a matcher/extractor part (Nuclei's named inputs).
type TCPInput struct {
	Data string `yaml:"data"`
	Hex  bool   `yaml:"hex,omitempty"`
	Read int    `yaml:"read,omitempty"`
	Name string `yaml:"name,omitempty"`
}

// Request is one probe inside a template. HTTP is the default transport;
// Protocol "dns" resolves Path as a DNS name, "tcp" dials Path as host:port.
type Request struct {
	// Protocol selects the probe transport: "" / "http" (default), "dns"
	// or "tcp".
	Protocol string `yaml:"protocol,omitempty"`
	// DNSRecordType is the record type queried by a dns probe (A, AAAA,
	// CNAME, MX, NS, TXT, SRV, PTR; A when empty).
	DNSRecordType string `yaml:"dns-type,omitempty"`
	// Inputs are the byte sequences a tcp probe writes, in order.
	Inputs []TCPInput `yaml:"inputs,omitempty"`
	// ReadSize caps the response bytes a tcp probe reads (default 4096).
	ReadSize int `yaml:"read-size,omitempty"`
	// TLS wraps a tcp probe's connection in TLS (Nuclei hosts written as
	// tls://host).
	TLS bool `yaml:"tls,omitempty"`
	// TLSMinVersion/TLSMaxVersion pin the TLS version for ssl probes
	// (ssl30, tls10, tls11, tls12, tls13); empty means the Go defaults.
	TLSMinVersion string            `yaml:"tls-min-version,omitempty"`
	TLSMaxVersion string            `yaml:"tls-max-version,omitempty"`
	Method        string            `yaml:"method,omitempty"`
	Path          string            `yaml:"path"`
	Headers       map[string]string `yaml:"headers,omitempty"`
	Body          string            `yaml:"body,omitempty"`
	Condition     string            `yaml:"condition,omitempty"` // and (default) | or
	Matchers      []Matcher         `yaml:"matchers"`
	Extractors    []Extractor       `yaml:"extractors,omitempty"`
}

// Template is one parsed detection template.
type Template struct {
	ID       string    `yaml:"id"`
	Info     Info      `yaml:"info"`
	Requests []Request `yaml:"requests"`

	// compat marks a document lowered from the Nuclei format. The
	// compatibility layer may use constructs the strict native format
	// rejects (named response parts, uppercase ids already normalized,
	// ...); everything else is validated by the same rules.
	compat bool
}

// Parse decodes and validates one template document. The native format
// decodes strictly (unknown fields are errors, so typos cannot silently
// neuter a check). A document that fails strict decoding gets one chance
// at the Nuclei-format subset (nuclei_compat.go): if it carries `http:`
// blocks it is lowered onto the native model and validated by the same
// rules; otherwise the original strict error is returned unchanged.
func Parse(data []byte) (Template, error) {
	var t Template
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&t); err != nil {
		converted, ok, cerr := parseNucleiCompat(data)
		if cerr != nil {
			// The compat layer understood the document better than the
			// strict decoder, so its error names the real obstacle; dropping
			// it would report the misleading strict field error instead.
			if strings.HasPrefix(cerr.Error(), "templates:") {
				return Template{}, cerr
			}
			return Template{}, fmt.Errorf("templates: parse: %w", cerr)
		}
		if !ok {
			if hint := unsupportedFamilyHint(data); hint != "" {
				return Template{}, fmt.Errorf("templates: %s", hint)
			}
			return Template{}, fmt.Errorf("templates: parse: %w", err)
		}
		if verr := converted.Validate(); verr != nil {
			return Template{}, verr
		}
		return converted, nil
	}
	if err := t.Validate(); err != nil {
		return Template{}, err
	}
	return t, nil
}

var validSeverities = map[string]bool{
	"critical": true, "high": true, "medium": true, "low": true, "info": true,
}

// Validate checks the template's structural contract.
func (t *Template) Validate() error {
	if strings.TrimSpace(t.ID) == "" {
		return fmt.Errorf("templates: id is required")
	}
	for _, r := range t.ID {
		ok := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_'
		if !ok {
			return fmt.Errorf("templates: id %q contains invalid character %q (use lowercase letters, digits, '-' or '_')", t.ID, r)
		}
	}
	if strings.TrimSpace(t.Info.Name) == "" {
		return fmt.Errorf("templates: %s: info.name is required", t.ID)
	}
	if !validSeverities[strings.ToLower(t.Info.Severity)] {
		return fmt.Errorf("templates: %s: info.severity %q must be one of critical, high, medium, low, info", t.ID, t.Info.Severity)
	}
	t.Info.Severity = strings.ToLower(t.Info.Severity)
	if len(t.Requests) == 0 {
		return fmt.Errorf("templates: %s: at least one request is required", t.ID)
	}
	for i := range t.Requests {
		req := &t.Requests[i]
		switch strings.ToLower(strings.TrimSpace(req.Protocol)) {
		case "", "http":
			req.Protocol = "http"
			if req.Method == "" {
				req.Method = "GET"
			}
			switch strings.ToUpper(req.Method) {
			case "GET", "POST", "PUT", "DELETE", "HEAD", "PATCH", "OPTIONS":
				req.Method = strings.ToUpper(req.Method)
			default:
				// The compat layer keeps the full HTTP method space
				// (TRACE, PURGE, CONNECT, payload-substituted
				// {{verb}}, ...): any RFC 7230 token is a legal
				// method. Native templates stay strict so typos
				// cannot silently neuter a check.
				if !t.compat || !validMethodToken(req.Method) {
					return fmt.Errorf("templates: %s: request %d: unsupported method %q", t.ID, i, req.Method)
				}
			}
		case "dns":
			req.Protocol = "dns"
			req.Method = "DNS" // display only: evidence and reports
			req.DNSRecordType = strings.ToUpper(strings.TrimSpace(req.DNSRecordType))
			if req.DNSRecordType == "" {
				req.DNSRecordType = "A"
			}
			if req.Headers != nil || req.Body != "" {
				return fmt.Errorf("templates: %s: request %d: dns probes cannot carry headers or a body", t.ID, i)
			}
		case "tcp":
			req.Protocol = "tcp"
			req.Method = "TCP" // display only: evidence and reports
			if req.Headers != nil || req.Body != "" {
				return fmt.Errorf("templates: %s: request %d: tcp probes cannot carry headers or a body (use inputs)", t.ID, i)
			}
			if req.ReadSize == 0 {
				req.ReadSize = 4096
			}
			if req.ReadSize < 0 || req.ReadSize > maxResponseBody {
				return fmt.Errorf("templates: %s: request %d: read-size %d out of range (0-%d)", t.ID, i, req.ReadSize, maxResponseBody)
			}
			for j := range req.Inputs {
				// Hex with template variables can only be checked after
				// substitution, at run time.
				if req.Inputs[j].Hex && !strings.Contains(req.Inputs[j].Data, "{{") {
					if _, herr := hex.DecodeString(strings.TrimSpace(req.Inputs[j].Data)); herr != nil {
						return fmt.Errorf("templates: %s: request %d input %d: bad hex %q: %w", t.ID, i, j, req.Inputs[j].Data, herr)
					}
				}
				if req.Inputs[j].Read < 0 || req.Inputs[j].Read > maxResponseBody {
					return fmt.Errorf("templates: %s: request %d input %d: read %d out of range (0-%d)", t.ID, i, j, req.Inputs[j].Read, maxResponseBody)
				}
			}
		case "ssl":
			req.Protocol = "ssl"
			req.Method = "SSL" // display only: evidence and reports
			if req.Headers != nil || req.Body != "" {
				return fmt.Errorf("templates: %s: request %d: ssl probes cannot carry headers or a body", t.ID, i)
			}
			if _, ok := tlsVersionValue(req.TLSMinVersion); !ok && req.TLSMinVersion != "" {
				return fmt.Errorf("templates: %s: request %d: unknown tls version %q (ssl30|tls10|tls11|tls12|tls13)", t.ID, i, req.TLSMinVersion)
			}
			if _, ok := tlsVersionValue(req.TLSMaxVersion); !ok && req.TLSMaxVersion != "" {
				return fmt.Errorf("templates: %s: request %d: unknown tls version %q (ssl30|tls10|tls11|tls12|tls13)", t.ID, i, req.TLSMaxVersion)
			}
		default:
			return fmt.Errorf("templates: %s: request %d: unsupported protocol %q (http, dns, tcp or ssl)", t.ID, i, req.Protocol)
		}
		if req.Path == "" {
			return fmt.Errorf("templates: %s: request %d: path is required", t.ID, i)
		}
		switch strings.ToLower(req.Condition) {
		case "", "and":
			req.Condition = "and"
		case "or":
			req.Condition = "or"
		default:
			return fmt.Errorf("templates: %s: request %d: condition %q must be and or or", t.ID, i, req.Condition)
		}
		// A request with neither matchers nor extractors is legal: it is a
		// setup/chaining step (Nuclei runs it and never reports it). It can
		// never produce a finding, so it cannot manufacture a false positive.
		for j := range req.Extractors {
			ex := &req.Extractors[j]
			if strings.TrimSpace(ex.Name) == "" {
				return fmt.Errorf("templates: %s: request %d extractor %d: name is required", t.ID, i, j)
			}
			switch strings.ToLower(ex.Type) {
			case "regex", "json", "dsl", "kval", "xpath":
				ex.Type = strings.ToLower(ex.Type)
			default:
				return fmt.Errorf("templates: %s: request %d extractor %d: unknown type %q (regex|json|dsl|kval|xpath are supported)", t.ID, i, j, ex.Type)
			}
			if ex.Group < 0 {
				return fmt.Errorf("templates: %s: request %d extractor %d (%s): group %d out of range (must be >= 0)", t.ID, i, j, ex.Name, ex.Group)
			}
			switch lowered := strings.ToLower(ex.Part); {
			case lowered == "" || lowered == "all":
				if ex.Type == "json" || ex.Type == "xpath" {
					// Both extractors need the body alone: a JSON
					// document or an HTML tree, not the header dump
					// prepended to it.
					ex.Part = "body"
				} else {
					ex.Part = "all"
				}
			case lowered == "header" || lowered == "body":
				ex.Part = lowered
			case isIndexedPart(lowered):
				ex.Part = lowered
			case lowered == "interactsh_protocol" || lowered == "interactsh_request":
				ex.Part = lowered
			case lowered == "response":
				ex.Part = "all"
			case t.compat && isNamedPart(lowered):
				// Nuclei named part: a specific response header
				// (location, server, content_type_2, ...) or an
				// extractor variable; resolved at run time.
				ex.Part = lowered
			case lowered == "content_type" || lowered == "set_cookie":
				ex.Part = "header"
			default:
				return fmt.Errorf("templates: %s: request %d extractor %d (%s): part %q must be header, body or all", t.ID, i, j, ex.Name, ex.Part)
			}
			if ex.Type == "json" {
				if len(ex.JSON) == 0 {
					return fmt.Errorf("templates: %s: request %d extractor %d (%s): json extractor needs at least one path", t.ID, i, j, ex.Name)
				}
				continue
			}
			if ex.Type == "kval" {
				if len(ex.KVal) == 0 {
					return fmt.Errorf("templates: %s: request %d extractor %d (%s): kval extractor needs at least one key", t.ID, i, j, ex.Name)
				}
				continue
			}
			if ex.Type == "xpath" {
				if len(ex.XPath) == 0 {
					return fmt.Errorf("templates: %s: request %d extractor %d (%s): xpath extractor needs at least one expression", t.ID, i, j, ex.Name)
				}
				for _, expr := range ex.XPath {
					if _, xerr := xpath.Compile(expr); xerr != nil {
						return fmt.Errorf("templates: %s: request %d extractor %d (%s): bad xpath %q: %w", t.ID, i, j, ex.Name, expr, xerr)
					}
				}
				continue
			}
			if ex.Type == "dsl" {
				if len(ex.DSL) == 0 {
					return fmt.Errorf("templates: %s: request %d extractor %d (%s): dsl extractor needs at least one expression", t.ID, i, j, ex.Name)
				}
				ex.compiledDSL = ex.compiledDSL[:0]
				for _, expr := range ex.DSL {
					node, perr := parseDSL(expr)
					if perr != nil {
						return fmt.Errorf("templates: %s: request %d extractor %d (%s): bad dsl %q: %w", t.ID, i, j, ex.Name, expr, perr)
					}
					ex.compiledDSL = append(ex.compiledDSL, node)
				}
				continue
			}
			if ex.Regex == "" {
				return fmt.Errorf("templates: %s: request %d extractor %d (%s): regex is required", t.ID, i, j, ex.Name)
			}
			re, err := regexp.Compile(caseInsensitivePattern(ex.Regex, ex.CaseInsensitive))
			if err != nil {
				return fmt.Errorf("templates: %s: request %d extractor %d (%s): bad regex: %w", t.ID, i, j, ex.Name, err)
			}
			ex.compiled = re
		}
		for j := range req.Matchers {
			m := &req.Matchers[j]
			loweredPart := strings.ToLower(m.Part)
			switch {
			case loweredPart == "" || loweredPart == "all":
				m.Part = "all"
			case loweredPart == "header" || loweredPart == "body":
				m.Part = loweredPart
			case isIndexedPart(loweredPart):
				// body_2 / header_1: the Nth response of this template
				// (1-based), Nuclei multi-request part referencing.
				m.Part = loweredPart
			case loweredPart == "interactsh_protocol" || loweredPart == "interactsh_request":
				m.Part = loweredPart
			case loweredPart == "response":
				// Nuclei's response part is the whole response:
				// the combined dump+body haystack.
				m.Part = "all"
			case t.compat && isNamedPart(loweredPart):
				// Nuclei named part (specific header or extractor
				// variable); resolved at run time.
				m.Part = loweredPart
			case loweredPart == "content_type" || loweredPart == "set_cookie":
				// Nuclei corpus parts that name a specific response
				// header; both live in the header dump, so header
				// scoping is the faithful available approximation.
				m.Part = "header"
			default:
				return fmt.Errorf("templates: %s: request %d matcher %d: part %q must be header, body or all", t.ID, i, j, m.Part)
			}
			switch strings.ToLower(m.Type) {
			case "status":
				if len(m.Status) == 0 {
					return fmt.Errorf("templates: %s: request %d matcher %d: status matcher needs at least one status code", t.ID, i, j)
				}
				for _, code := range m.Status {
					if code < 100 || code > 599 {
						return fmt.Errorf("templates: %s: request %d matcher %d: status %d out of range 100-599", t.ID, i, j, code)
					}
				}
			case "size":
				if len(m.Size) == 0 {
					return fmt.Errorf("templates: %s: request %d matcher %d: size matcher needs at least one size", t.ID, i, j)
				}
				for _, n := range m.Size {
					if n < 0 {
						return fmt.Errorf("templates: %s: request %d matcher %d: size %d out of range (must be >= 0)", t.ID, i, j, n)
					}
				}
				// Nuclei measures the body by default; the combined
				// haystack default would silently include the header
				// dump. Explicit part: all remains available.
				if m.Part == "all" {
					m.Part = "body"
				}
			case "binary":
				if len(m.Binary) == 0 {
					return fmt.Errorf("templates: %s: request %d matcher %d: binary matcher needs at least one pattern", t.ID, i, j)
				}
				m.compiledBytes = m.compiledBytes[:0]
				for _, pat := range m.Binary {
					decoded, derr := decodeBinaryPattern(pat)
					if derr != nil {
						return fmt.Errorf("templates: %s: request %d matcher %d: bad binary pattern %q: %w", t.ID, i, j, pat, derr)
					}
					m.compiledBytes = append(m.compiledBytes, decoded)
				}
				if m.Part == "all" {
					m.Part = "body"
				}
			case "word":
				if len(m.Words) == 0 {
					return fmt.Errorf("templates: %s: request %d matcher %d: word matcher needs at least one word", t.ID, i, j)
				}
			case "regex":
				if len(m.Regex) == 0 {
					return fmt.Errorf("templates: %s: request %d matcher %d: regex matcher needs at least one pattern", t.ID, i, j)
				}
				m.compiled = m.compiled[:0]
				for _, pat := range m.Regex {
					re, err := regexp.Compile(caseInsensitivePattern(pat, m.CaseInsensitive))
					if err != nil {
						return fmt.Errorf("templates: %s: request %d matcher %d: bad regex %q: %w", t.ID, i, j, pat, err)
					}
					m.compiled = append(m.compiled, re)
				}
			case "xpath":
				if len(m.XPath) == 0 {
					return fmt.Errorf("templates: %s: request %d matcher %d: xpath matcher needs at least one expression", t.ID, i, j)
				}
				for _, expr := range m.XPath {
					if _, xerr := xpath.Compile(expr); xerr != nil {
						return fmt.Errorf("templates: %s: request %d matcher %d: bad xpath %q: %w", t.ID, i, j, expr, xerr)
					}
				}
			case "dsl":
				if len(m.DSL) == 0 {
					return fmt.Errorf("templates: %s: request %d matcher %d: dsl matcher needs at least one expression", t.ID, i, j)
				}
				m.compiledDSL = m.compiledDSL[:0]
				for _, expr := range m.DSL {
					node, perr := parseDSL(expr)
					if perr != nil {
						return fmt.Errorf("templates: %s: request %d matcher %d: bad dsl %q: %w", t.ID, i, j, expr, perr)
					}
					m.compiledDSL = append(m.compiledDSL, node)
				}
			default:
				return fmt.Errorf("templates: %s: request %d matcher %d: unknown type %q (status|word|regex|size|binary|dsl|xpath)", t.ID, i, j, m.Type)
			}
			m.Type = strings.ToLower(m.Type)
		}
	}
	return nil
}

// validMethodToken reports whether s is an RFC 7230 method token, allowing
// {{...}} placeholders that payload expansion or extractors fill at run time.
func validMethodToken(s string) bool {
	if s == "" {
		return false
	}
	const extra = "!#$%&'*+-.^_`|~"
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9':
		case strings.ContainsRune(extra, r):
		case r == '{' || r == '}':
		default:
			return false
		}
	}
	return true
}

// isNamedPart reports whether part looks like a Nuclei named part: an
// identifier of lowercase letters, digits and underscores, optionally with a
// trailing _<n> response index (content_type_2, server, os_info).
func isNamedPart(part string) bool {
	if part == "" {
		return false
	}
	base := part
	if i := strings.LastIndexByte(base, '_'); i > 0 {
		if n, err := strconv.Atoi(base[i+1:]); err == nil && n >= 1 {
			base = base[:i]
		}
	}
	if base == "" {
		return false
	}
	for _, r := range base {
		ok := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_'
		if !ok {
			return false
		}
	}
	// Require a letter so pure numbers ("1") stay invalid.
	return strings.IndexFunc(base, func(r rune) bool { return r >= 'a' && r <= 'z' }) >= 0
}

// isIndexedPart reports whether part is body_<n> or header_<n> with
// n >= 1 (Nuclei multi-response part reference, 1-based).
func isIndexedPart(part string) bool {
	for _, prefix := range []string{"body_", "header_"} {
		if strings.HasPrefix(part, prefix) {
			n, err := strconv.Atoi(part[len(prefix):])
			return err == nil && n >= 1
		}
	}
	return false
}

// indexedPartIndex extracts the 1-based index from body_<n>/header_<n>.
func indexedPartIndex(part string) int {
	i := strings.IndexByte(part, '_')
	if i < 0 {
		return 0
	}
	n, err := strconv.Atoi(part[i+1:])
	if err != nil || n < 1 {
		return 0
	}
	return n
}

// decodeBinaryPattern decodes a binary-matcher pattern the way Nuclei
// templates write them: hex first, then base64 (padded or raw). Anything
// else is a validation error — a pattern that silently degraded to its
// literal text would match the wrong bytes.
func decodeBinaryPattern(pat string) ([]byte, error) {
	if decoded, err := hex.DecodeString(pat); err == nil {
		return decoded, nil
	}
	if decoded, err := base64.StdEncoding.DecodeString(pat); err == nil {
		return decoded, nil
	}
	if decoded, err := base64.RawStdEncoding.DecodeString(pat); err == nil {
		return decoded, nil
	}
	return nil, fmt.Errorf("neither hex nor base64")
}

// caseInsensitivePattern compiles pat case-insensitively when requested.
// A leading (?i) scope is prepended; patterns that already carry their own
// flag groups (e.g. (?m), (?P<name>...)) remain valid after it.
func caseInsensitivePattern(pat string, insensitive bool) string {
	if !insensitive || strings.HasPrefix(pat, "(?i)") {
		return pat
	}
	return "(?i)" + pat
}
