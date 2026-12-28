package templates

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/antchfx/htmlquery"

	"github.com/asadbekabdulboqiyev/sift/internal/scanner"
)

const maxResponseBody = 1 << 20 // 1 MiB matcher haystack cap

// Run executes templates against baseURL through gate. Every request goes
// through the gate (scope/rate/budget/dial-control/dry-run), so templates
// cannot widen what the operator authorized. Per-request failures (gate
// refusals, dry-run, network) are returned in errs with template context
// and never abort the remaining templates.
func Run(ctx context.Context, baseURL string, gate *scanner.Guard, tmpls []Template) (findings []scanner.Vulnerability, errs []error) {
	base, err := url.Parse(baseURL)
	if err != nil || base.Host == "" {
		return nil, []error{fmt.Errorf("templates: invalid target %q", baseURL)}
	}
	for _, t := range tmpls {
		// Extractor variables are scoped to one template run (request
		// chaining): values captured by earlier requests feed later ones.
		// Nuclei built-ins are seeded first so {{BaseURL}} & friends work
		// in converted templates; extractors may shadow them per run.
		vars := map[string]string{
			"BaseURL":  base.Scheme + "://" + base.Host,
			"Scheme":   base.Scheme,
			"Hostname": base.Hostname(),
			"Host":     base.Hostname(),
			"FQDN":     base.Hostname(),
			"Port":     base.Port(),
		}
		// OAST (local listener, see oast.go): templates that embed
		// {{interactsh-url}} or match on interactsh_protocol get a
		// fresh loopback listener and token for this run.
		var oast *oastListener
		oastToken := ""
		if templateNeedsOAST(t) {
			if listener, lerr := startOASTListener(); lerr == nil {
				oast = listener
				oastToken = newOASTToken()
				vars["interactsh-url"] = oastToken + ".localhost:" + strconv.Itoa(listener.port())
			}
		}
		closeOAST := func() {
			if oast != nil {
				_ = oast.close()
			}
		}
		// Prior response bodies/header dumps in execution order, for
		// body_N/header_N part references from later requests.
		var priorBodies, priorHeaders []string
		for ri, req := range t.Requests {
			if ctx.Err() != nil {
				closeOAST()
				errs = append(errs, fmt.Errorf("templates: %s: %w", t.ID, ctx.Err()))
				return findings, errs
			}
			f, respBody, respHeaders, err := runRequest(ctx, base, gate, t, req, ri, vars, priorBodies, priorHeaders, oast, oastToken)
			if err != nil {
				errs = append(errs, fmt.Errorf("templates: %s request %d: %w", t.ID, ri, err))
				continue
			}
			priorBodies = append(priorBodies, respBody)
			priorHeaders = append(priorHeaders, respHeaders)
			if f != nil {
				findings = append(findings, *f)
			}
		}
		closeOAST()
	}
	return findings, errs
}

// templateNeedsOAST reports whether any request embeds the
// {{interactsh-url}} variable or matches on interactsh_protocol.
func templateNeedsOAST(t Template) bool {
	for _, req := range t.Requests {
		if requestNeedsOAST(req) {
			return true
		}
	}
	return false
}

func requestNeedsOAST(req Request) bool {
	if strings.Contains(req.Path, "interactsh-url") || strings.Contains(req.Body, "interactsh-url") {
		return true
	}
	for _, v := range req.Headers {
		if strings.Contains(v, "interactsh-url") {
			return true
		}
	}
	for _, m := range req.Matchers {
		if m.Part == "interactsh_protocol" || m.Part == "interactsh_request" {
			return true
		}
		for _, expr := range m.DSL {
			if strings.Contains(expr, "interactsh") {
				return true
			}
		}
	}
	return false
}

// substituteVars replaces {{name}} placeholders from extractor vars.
// An unresolved placeholder is an error (the request would otherwise go
// out with literal braces and silently miss its target).
func substituteVars(s string, vars map[string]string) (string, error) {
	out := s
	for name, val := range vars {
		out = strings.ReplaceAll(out, "{{"+name+"}}", val)
	}
	if strings.Contains(out, "{{") {
		return "", fmt.Errorf("unresolved template variable in %q", s)
	}
	return out, nil
}

func runRequest(ctx context.Context, base *url.URL, gate *scanner.Guard, t Template, req Request, ri int, vars map[string]string, priorBodies, priorHeaders []string, oast *oastListener, oastToken string) (*scanner.Vulnerability, string, string, error) {
	name, err := substituteVars(req.Path, vars)
	if err != nil {
		return nil, "", "", err
	}
	var (
		resp        *http.Response
		bodyBytes   []byte
		durationSec float64
		target      *url.URL
	)
	switch req.Protocol {
	case "dns":
		started := time.Now()
		answer, derr := lookupDNS(ctx, gate, base, name, req.DNSRecordType)
		if derr != nil {
			return nil, "", "", derr
		}
		durationSec = time.Since(started).Seconds()
		bodyBytes = []byte(answer)
		target = base
		// A synthetic response: DNS answers have no HTTP status or
		// headers, but the shared matcher/extractor path expects one.
		resp = &http.Response{Header: http.Header{}, Request: &http.Request{URL: base}}
	case "tcp":
		started := time.Now()
		inputs := make([]TCPInput, len(req.Inputs))
		for i, in := range req.Inputs {
			data, serr := substituteVars(in.Data, vars)
			if serr != nil {
				return nil, "", "", serr
			}
			inputs[i] = TCPInput{Data: data, Hex: in.Hex, Read: in.Read, Name: in.Name}
		}
		response, named, terr := runTCP(ctx, gate, name, inputs, req.ReadSize, req.TLS)
		if terr != nil {
			return nil, "", "", terr
		}
		// Named input responses become parts for matchers/extractors
		// (Nuclei's `name:` on an input).
		for k, v := range named {
			vars[k] = v
		}
		durationSec = time.Since(started).Seconds()
		bodyBytes = []byte(response)
		target = base
		resp = &http.Response{Header: http.Header{}, Request: &http.Request{URL: base}}
	case "ssl":
		started := time.Now()
		doc, fields, serr := runSSL(ctx, gate, name, req.TLSMinVersion, req.TLSMaxVersion)
		if serr != nil {
			return nil, "", "", serr
		}
		for k, v := range fields {
			vars[k] = v
		}
		durationSec = time.Since(started).Seconds()
		bodyBytes = []byte(doc)
		target = base
		resp = &http.Response{Header: http.Header{}, Request: &http.Request{URL: base}}
	default:
		target, err = resolvePath(base, name)
		if err != nil {
			return nil, "", "", err
		}
		var body io.Reader
		if req.Body != "" {
			substitutedBody, berr := substituteVars(req.Body, vars)
			if berr != nil {
				return nil, "", "", berr
			}
			body = strings.NewReader(substitutedBody)
		}
		method, merr := substituteVars(req.Method, vars)
		if merr != nil {
			return nil, "", "", merr
		}
		req.Method = method
		httpReq, herr := http.NewRequestWithContext(ctx, method, target.String(), body)
		if herr != nil {
			return nil, "", "", herr
		}
		httpReq.Header.Set("User-Agent", "Sift-Templates/1.0")
		for k, v := range req.Headers {
			substituted, serr := substituteVars(v, vars)
			if serr != nil {
				return nil, "", "", serr
			}
			httpReq.Header.Set(k, substituted)
		}
		started := time.Now()
		resp, err = gate.Do(httpReq)
		if err != nil {
			return nil, "", "", err
		}
		defer func() { _ = resp.Body.Close() }()
		bodyBytes, err = io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
		if err != nil {
			return nil, "", "", err
		}
		durationSec = time.Since(started).Seconds()
	}
	headerHaystack := headerDump(resp.Header)
	bodyHaystack := string(bodyBytes)
	haystack := headerHaystack + "\n" + bodyHaystack
	// Every response of this template in execution order, current last:
	// body_N/header_N parts and DSL variables index into these.
	allBodies := append(append([]string(nil), priorBodies...), bodyHaystack)
	allHeaders := append(append([]string(nil), priorHeaders...), headerHaystack)
	// OAST: give a blind callback a brief window to land before matchers
	// evaluate. Synchronous callbacks (target fetches during our request)
	// are already recorded; the wait covers slightly delayed ones.
	var protocols, interactionRequests []string
	if oast != nil && requestNeedsOAST(req) {
		for _, hit := range oast.waitFor(oastToken, 2*time.Second) {
			protocols = append(protocols, hit.Protocol)
			interactionRequests = append(interactionRequests, hit.Method+" "+hit.Host+hit.Path)
		}
	}
	pickPart := func(part string) string {
		switch {
		case part == "interactsh_protocol":
			return strings.Join(protocols, "\n")
		case part == "interactsh_request":
			return strings.Join(interactionRequests, "\n")
		case part == "header":
			return headerHaystack
		case part == "body":
			return bodyHaystack
		case isIndexedPart(part):
			idx := indexedPartIndex(part)
			if strings.HasPrefix(part, "body_") {
				if idx >= 1 && idx <= len(allBodies) {
					return allBodies[idx-1]
				}
				return ""
			}
			if idx >= 1 && idx <= len(allHeaders) {
				return allHeaders[idx-1]
			}
			return ""
		case part == "all":
			return haystack
		default:
			// Nuclei named part: an extractor variable first (version,
			// os_info, ...), otherwise a response header by name
			// (content_type_2 = 2nd response's Content-Type, server,
			// location, ...), underscores standing for dashes.
			return resolveNamedPart(part, headerHaystack, allHeaders, vars)
		}
	}

	// raw/body are per-response built-ins for tcp probes (Nuclei network
	// templates use them in DSL matchers); do not leak them into the
	// template-wide variables.
	envVars := vars
	if req.Protocol == "tcp" {
		envVars = make(map[string]string, len(vars)+2)
		for k, v := range vars {
			envVars[k] = v
		}
		envVars["raw"] = bodyHaystack
		envVars["body"] = bodyHaystack
	}
	env := dslEnv{
		StatusCode:          resp.StatusCode,
		Body:                bodyHaystack,
		Header:              headerHaystack,
		ContentType:         resp.Header.Get("Content-Type"),
		ContentLength:       len(bodyBytes),
		DurationSec:         durationSec,
		Scheme:              base.Scheme,
		Host:                base.Hostname(),
		Port:                base.Port(),
		Bodies:              allBodies,
		Headers:             allHeaders,
		Interactions:        protocols,
		InteractionRequests: interactionRequests,
		Path:                target.Path,
		Vars:                envVars,
		All:                 haystack,
		Lower:               &lowerCache{},
	}

	// Extractors run on every response (matched or not — chaining is
	// about data flow, matcher outcome gates only the finding).
	captured := 0
	for _, ex := range req.Extractors {
		part := pickPart(ex.Part)
		if ex.Type == "json" {
			if val, found := extractJSONPath(part, ex.JSON); found {
				vars[ex.Name] = val
				captured++
			}
			continue
		}
		if ex.Type == "kval" {
			if val, found := extractKVal(part, ex.KVal); found {
				vars[ex.Name] = val
				captured++
			}
			continue
		}
		if ex.Type == "xpath" {
			if val, found := extractXPath(part, ex.XPath); found {
				vars[ex.Name] = val
				captured++
			}
			continue
		}
		if ex.Type == "dsl" {
			nodes := ex.compiledDSL
			if len(nodes) == 0 {
				for _, e := range ex.DSL {
					if node, perr := parseDSL(e); perr == nil {
						nodes = append(nodes, node)
					}
				}
			}
			for _, node := range nodes {
				if v, err := evalDSL(node, env); err == nil {
					vars[ex.Name] = v.toString()
					captured++
					break
				}
			}
			continue
		}
		if ex.compiled == nil {
			continue // hand-built template bypassing Parse; nothing to extract with
		}
		m := ex.compiled.FindStringSubmatch(part)
		if m == nil {
			continue
		}
		group := ex.Group
		if group == 0 && len(m) > 1 {
			group = 1
		}
		if group >= len(m) {
			continue // requested group does not exist in this match
		}
		vars[ex.Name] = m[group]
		captured++
	}

	matchedAny := false
	matchedAll := true
	var evidence []string
	for _, m := range req.Matchers {
		ok, why := evalMatcher(m, resp.StatusCode, headerHaystack, bodyHaystack, env)
		if m.Negative {
			ok = !ok
			why += " (negated)"
		}
		if ok {
			matchedAny = true
			evidence = append(evidence, why)
		} else {
			matchedAll = false
		}
	}
	var matched bool
	switch {
	case len(req.Matchers) == 0:
		// Extractor-only block: a finding iff an extractor captured a
		// value (validation guarantees at least one of the two exists).
		matched = captured > 0
		if matched {
			evidence = append(evidence, fmt.Sprintf("%d extractor value(s) captured", captured))
		}
	case req.Condition == "or":
		matched = matchedAny
	default:
		matched = matchedAll
	}
	if !matched {
		return nil, bodyHaystack, headerHaystack, nil
	}
	finalURL := target.String()
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	ev := fmt.Sprintf("template %s: %s %s matched (%s)", t.ID, req.Method, name, strings.Join(evidence, "; "))
	if t.Info.Description != "" {
		ev += " — " + t.Info.Description
	}
	poc := curlExample(req.Method, finalURL, req.Headers, req.Body)
	switch req.Protocol {
	case "dns":
		// curl cannot express a DNS query; show the equivalent lookup.
		poc = fmt.Sprintf("dig +short %s %s", req.DNSRecordType, strings.TrimSuffix(name, "."))
	case "tcp":
		poc = fmt.Sprintf("nc %s", name)
	case "ssl":
		poc = fmt.Sprintf("openssl s_client -connect %s", name)
	}
	return &scanner.Vulnerability{
		ID:          t.ID,
		Title:       t.Info.Name,
		Severity:    t.Info.Severity,
		Category:    "template",
		CWE:         t.Info.CWE,
		URL:         finalURL,
		Evidence:    ev,
		Remediation: t.Info.Remediation,
		PoC:         poc,
	}, bodyHaystack, headerHaystack, nil
}

func evalMatcher(m Matcher, status int, headerHaystack, bodyHaystack string, env dslEnv) (bool, string) {
	// Part selection (Nuclei parity): header/body test only that slice of
	// the response; all (the default) tests the historical combined dump.
	// The runner computes the combined haystack once and passes it in.
	haystack := env.All
	if haystack == "" {
		haystack = headerHaystack + "\n" + bodyHaystack
	}
	switch {
	case m.Part == "interactsh_protocol":
		haystack = strings.Join(env.Interactions, "\n")
	case m.Part == "interactsh_request":
		haystack = strings.Join(env.InteractionRequests, "\n")
	case m.Part == "header":
		haystack = headerHaystack
	case m.Part == "body":
		haystack = bodyHaystack
	case isIndexedPart(m.Part):
		idx := indexedPartIndex(m.Part)
		haystack = ""
		if strings.HasPrefix(m.Part, "body_") {
			if idx >= 1 && idx <= len(env.Bodies) {
				haystack = env.Bodies[idx-1]
			}
		} else if idx >= 1 && idx <= len(env.Headers) {
			haystack = env.Headers[idx-1]
		}
	case m.Part != "" && m.Part != "all":
		// Named part (compat layer): extractor variable or header name.
		haystack = resolveNamedPart(m.Part, headerHaystack, env.Headers, env.Vars)
	}
	switch m.Type {
	case "status":
		for _, code := range m.Status {
			if status == code {
				return true, fmt.Sprintf("status %d", status)
			}
		}
		return false, fmt.Sprintf("status %d not in %v", status, m.Status)
	case "size":
		// Length of the selected part (body bytes as read, capped at
		// maxResponseBody upstream).
		n := len(haystack)
		for _, want := range m.Size {
			if n == want {
				return true, fmt.Sprintf("size %d in %v (%s)", n, m.Size, partOrAll(m.Part))
			}
		}
		return false, fmt.Sprintf("size %d not in %v (%s)", n, m.Size, partOrAll(m.Part))
	case "binary":
		patterns := m.compiledBytes
		if len(patterns) == 0 {
			// Hand-built template bypassing Parse: decode defensively.
			for _, pat := range m.Binary {
				if decoded, derr := decodeBinaryPattern(pat); derr == nil {
					patterns = append(patterns, decoded)
				}
			}
		}
		for _, pat := range patterns {
			if bytes.Contains([]byte(haystack), pat) {
				return true, fmt.Sprintf("binary pattern %q present (%s)", pat, partOrAll(m.Part))
			}
		}
		return false, fmt.Sprintf("no binary pattern present (%s)", partOrAll(m.Part))
	case "xpath":
		if val, ok := extractXPath(haystack, m.XPath); ok {
			return true, fmt.Sprintf("xpath matched %q", truncateStr(val, 80))
		}
		return false, "no xpath expression matched"
	case "dsl":
		exprs := m.compiledDSL
		if len(exprs) == 0 {
			// Hand-built template bypassing Parse: parse defensively.
			for _, e := range m.DSL {
				node, perr := parseDSL(e)
				if perr != nil {
					return false, fmt.Sprintf("dsl parse error: %v", perr)
				}
				exprs = append(exprs, node)
			}
		}
		label := func(i int) string {
			// Hand-built matchers can have parsed nodes without the
			// source strings; never index past the slice.
			if i < len(m.DSL) {
				return m.DSL[i]
			}
			return fmt.Sprintf("#%d", i)
		}
		for i, node := range exprs {
			v, err := evalDSL(node, env)
			if err != nil {
				return false, fmt.Sprintf("dsl %q error: %v", label(i), err)
			}
			if !v.truthy() {
				return false, fmt.Sprintf("dsl %q evaluated false", label(i))
			}
		}
		if len(exprs) == 0 {
			return false, "dsl matcher has no expressions"
		}
		return true, fmt.Sprintf("dsl %q true", truncateStr(label(0), 120))
	case "word":
		hay := haystack
		if m.CaseInsensitive {
			hay = env.Lower.get("word:"+m.Part, haystack)
		}
		for _, w := range m.Words {
			needle := w
			if m.CaseInsensitive {
				needle = strings.ToLower(w)
			}
			if strings.Contains(hay, needle) {
				return true, fmt.Sprintf("word %q present", w)
			}
		}
		return false, "no listed word present"
	case "regex":
		// Compiled at Parse/Validate; recompile defensively for
		// hand-constructed templates that bypassed Parse.
		for i, pat := range m.Regex {
			var re = m.compiled
			if re == nil || i >= len(re) {
				return false, fmt.Sprintf("regex %q not compiled (load via Parse)", pat)
			}
			if re[i].MatchString(haystack) {
				return true, fmt.Sprintf("regex %q matched", pat)
			}
		}
		return false, "no regex matched"
	}
	return false, "unknown matcher"
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

// extractXPath evaluates XPath expressions over text parsed as HTML and
// returns the first non-empty result. Attribute selections work too (the
// library represents them as text nodes holding the attribute value).
func extractXPath(text string, exprs []string) (string, bool) {
	doc, err := htmlquery.Parse(strings.NewReader(text))
	if err != nil {
		return "", false
	}
	for _, expr := range exprs {
		nodes, qerr := htmlquery.QueryAll(doc, expr)
		if qerr != nil {
			continue
		}
		for _, n := range nodes {
			if val := strings.TrimSpace(htmlquery.InnerText(n)); val != "" {
				return val, true
			}
		}
	}
	return "", false
}

// extractKVal finds the first "key: value" or "key=value" line whose key
// matches one of keys case-insensitively (Nuclei's kval extractor).
func extractKVal(text string, keys []string) (string, bool) {
	// Nuclei writes keys in snake_case while headers use dashes
	// (content_type vs Content-Type), so both sides normalize dash and
	// space to underscore before comparing.
	normalize := func(k string) string {
		k = strings.ToLower(strings.TrimSpace(k))
		k = strings.ReplaceAll(k, "-", "_")
		k = strings.ReplaceAll(k, " ", "_")
		return k
	}
	want := make(map[string]bool, len(keys))
	for _, k := range keys {
		want[normalize(k)] = true
	}
	// JSON object form: ssl probes and any JSON response expose their
	// fields as keys (Nuclei's kval extractor reads a response map).
	var obj map[string]any
	if err := json.Unmarshal([]byte(text), &obj); err == nil {
		for k, v := range obj {
			if want[normalize(k)] {
				if s := formatJSONValue(v); s != "" {
					return s, true
				}
			}
		}
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		sep := strings.IndexAny(line, ":=")
		if sep <= 0 {
			continue
		}
		key := normalize(line[:sep])
		if !want[key] {
			continue
		}
		value := strings.TrimSpace(line[sep+1:])
		if value == "" {
			continue
		}
		return value, true
	}
	return "", false
}

// extractJSONPath resolves the first matching dot-path against a JSON
// document (gjson-subset navigation: keys, [index], [] wildcard-first).
// Returns the formatted scalar, or ("", false) when the document is not
// JSON, a path misses, or the value is null.
func extractJSONPath(document string, paths []string) (string, bool) {
	var root any
	if err := json.Unmarshal([]byte(document), &root); err != nil {
		return "", false
	}
	for _, p := range paths {
		if val, found := resolveJSONPath(root, p); found && val != nil {
			return formatJSONValue(val), true
		}
	}
	return "", false
}

func formatJSONValue(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	default:
		data, err := json.Marshal(t)
		if err != nil {
			return fmt.Sprintf("%v", t)
		}
		return string(data)
	}
}

func resolveJSONPath(root any, path string) (any, bool) {
	path = strings.TrimSpace(path)
	path = strings.TrimPrefix(path, "$")
	var steps []string
	var cur strings.Builder
	depth := 0
	flush := func() {
		if cur.Len() > 0 {
			steps = append(steps, cur.String())
			cur.Reset()
		}
	}
	for _, r := range path {
		switch {
		case r == '[':
			flush()
			depth++
			cur.WriteRune(r)
		case r == ']':
			depth--
			cur.WriteRune(r)
		case r == '.' && depth == 0:
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()

	current := root
	for _, step := range steps {
		step = strings.TrimSpace(step)
		if step == "" {
			continue
		}
		if strings.HasPrefix(step, "[") && strings.HasSuffix(step, "]") {
			inner := strings.TrimSpace(step[1 : len(step)-1])
			switch currentT := current.(type) {
			case []any:
				if inner == "" {
					if len(currentT) == 0 {
						return nil, false
					}
					current = currentT[0]
					continue
				}
				idx, err := strconv.Atoi(inner)
				if err != nil || idx < 0 || idx >= len(currentT) {
					return nil, false
				}
				current = currentT[idx]
			case map[string]any:
				if inner == "" {
					// Wildcard over an object: first value in sorted key
					// order (deterministic, documented approximation).
					keys := make([]string, 0, len(currentT))
					for k := range currentT {
						keys = append(keys, k)
					}
					sort.Strings(keys)
					if len(keys) == 0 {
						return nil, false
					}
					current = currentT[keys[0]]
					continue
				}
				v, ok := currentT[strings.Trim(inner, "\"'")]
				if !ok {
					return nil, false
				}
				current = v
			default:
				return nil, false
			}
			continue
		}
		obj, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		v, ok := obj[step]
		if !ok {
			return nil, false
		}
		current = v
	}
	return current, true
}

func partOrAll(part string) string {
	if part == "" {
		return "all"
	}
	return part
}

func resolvePath(base *url.URL, p string) (*url.URL, error) {
	ref, err := url.Parse(p)
	if err != nil {
		return nil, fmt.Errorf("bad path %q: %w", p, err)
	}
	if ref.IsAbs() {
		return ref, nil
	}
	return base.ResolveReference(ref), nil
}

// resolveNamedPart resolves a Nuclei named part: an extractor variable with
// that exact name wins, otherwise the part names a response header
// (underscores for dashes) optionally suffixed with _<n> for the Nth response.
func resolveNamedPart(part, currentHeaders string, allHeaders []string, vars map[string]string) string {
	if v, ok := vars[part]; ok {
		return v
	}
	base := part
	idx := 0
	if i := strings.LastIndexByte(base, '_'); i > 0 {
		if n, err := strconv.Atoi(base[i+1:]); err == nil && n >= 1 {
			idx = n
			base = base[:i]
		}
	}
	headers := currentHeaders
	if idx >= 1 {
		if idx > len(allHeaders) {
			return ""
		}
		headers = allHeaders[idx-1]
	}
	return headerValue(headers, strings.ReplaceAll(base, "_", "-"))
}

// headerValue returns the value(s) of the named header from a header dump
// ("Key: value\n" lines, see headerDump), case-insensitively. Multiple values
// are newline-joined. Missing headers return "".
func headerValue(dump, name string) string {
	var vals []string
	for _, line := range strings.Split(dump, "\n") {
		key, val, ok := strings.Cut(line, ": ")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), name) {
			continue
		}
		vals = append(vals, val)
	}
	return strings.Join(vals, "\n")
}

func headerDump(h http.Header) string {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		for _, v := range h[k] {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteString("\n")
		}
	}
	return b.String()
}

func curlExample(method, url string, headers map[string]string, body string) string {
	var b strings.Builder
	b.WriteString("curl -X ")
	b.WriteString(method)
	b.WriteString(" ")
	b.WriteString(url)
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&b, " -H %q", k+": "+headers[k])
	}
	if body != "" {
		fmt.Fprintf(&b, " -d %q", body)
	}
	return b.String()
}
