package templates

// nuclei_compat.go — Nuclei-format compatibility layer.
//
// Sift's native template format (see template.go) is a deliberate subset.
// Operators also hold Nuclei templates, and the ecosystems should not be
// walled off from each other: this file parses the common Nuclei `http:`
// subset — request blocks with path lists, `matchers-condition`,
// word/status/regex/size/binary matchers, and regex extractors — and
// lowers it onto the same Template/Request model the runner executes.
//
// Deliberately unsupported (a template using them fails validation with a
// clear error instead of silently mis-firing): workflows and the protocols
// beyond HTTP, DNS, TCP and SSL (file/headless/javascript/code/dast). Those
// templates lower onto protocol requests and run through the same guard.
// The lenient decode ignores Nuclei fields outside the subset (author,
// redirects, threads, ...) rather than rejecting the whole template.

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// flexString accepts any YAML scalar as its literal text (Nuclei mixes
// ints and strings: port: 21 vs port: "{{Port}}").
type flexString string

func (f *flexString) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.ScalarNode {
		return fmt.Errorf("templates: expected scalar, got kind %v", value.Kind)
	}
	*f = flexString(value.Value)
	return nil
}

// flexStringList accepts either a YAML sequence or a comma-separated
// scalar (Nuclei's info.tags appears in both shapes across the corpus).
type flexStringList []string

func (f *flexStringList) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.SequenceNode {
		var list []string
		for _, item := range value.Content {
			if item.Kind != yaml.ScalarNode {
				return fmt.Errorf("templates: expected scalar in list, got kind %v", item.Kind)
			}
			list = append(list, item.Value)
		}
		*f = list
		return nil
	}
	var scalar string
	if err := value.Decode(&scalar); err != nil {
		return err
	}
	var out []string
	for _, part := range strings.Split(scalar, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	*f = out
	return nil
}

type nucleiInfo struct {
	Name        string         `yaml:"name"`
	Severity    string         `yaml:"severity"`
	Description string         `yaml:"description"`
	CWE         string         `yaml:"cwe"`
	Remediation string         `yaml:"remediation"`
	Tags        flexStringList `yaml:"tags"`
}

type nucleiExtractor struct {
	Type  string   `yaml:"type"`
	Name  string   `yaml:"name"`
	Regex []string `yaml:"regex"`
	DSL   []string `yaml:"dsl"`
	JSON  []string `yaml:"json"`
	KVal  []string `yaml:"kval"`
	XPath []string `yaml:"xpath"`
	Group int      `yaml:"group"`
	Part  string   `yaml:"part"`
}

type nucleiRequestBlock struct {
	Method            string               `yaml:"method"`
	Path              []string             `yaml:"path"`
	Raw               []string             `yaml:"raw"`
	Headers           map[string]string    `yaml:"headers"`
	Body              string               `yaml:"body"`
	Payloads          map[string]yaml.Node `yaml:"payloads"`
	Attack            string               `yaml:"attack"`
	MatchersCondition string               `yaml:"matchers-condition"`
	Condition         string               `yaml:"condition"`
	Matchers          []Matcher            `yaml:"matchers"`
	Extractors        []nucleiExtractor    `yaml:"extractors"`
	// Fuzzing marks a DAST-style block: it has no fixed request, it fuzzes a
	// part with payloads. Detected so the template fails with a reason an
	// operator can act on instead of "at least one request is required".
	Fuzzing []yaml.Node `yaml:"fuzzing"`
}

type nucleiDNSBlock struct {
	Name              string            `yaml:"name"`
	Type              string            `yaml:"type"`
	Class             string            `yaml:"class"`
	MatchersCondition string            `yaml:"matchers-condition"`
	Condition         string            `yaml:"condition"`
	Matchers          []Matcher         `yaml:"matchers"`
	Extractors        []nucleiExtractor `yaml:"extractors"`
}

type nucleiTCPInput struct {
	Data string `yaml:"data"`
	Type string `yaml:"type"`
	Read int    `yaml:"read"`
	Name string `yaml:"name"`
}

type nucleiTCPBlock struct {
	Inputs            []nucleiTCPInput  `yaml:"inputs"`
	Host              flexStringList    `yaml:"host"`
	Port              flexString        `yaml:"port"`
	ReadSize          int               `yaml:"read-size"`
	MatchersCondition string            `yaml:"matchers-condition"`
	Condition         string            `yaml:"condition"`
	Matchers          []Matcher         `yaml:"matchers"`
	Extractors        []nucleiExtractor `yaml:"extractors"`
}

type nucleiSSLBlock struct {
	Address           flexStringList    `yaml:"address"`
	MinVersion        flexString        `yaml:"min_version"`
	MaxVersion        flexString        `yaml:"max_version"`
	MatchersCondition string            `yaml:"matchers-condition"`
	Condition         string            `yaml:"condition"`
	Matchers          []Matcher         `yaml:"matchers"`
	Extractors        []nucleiExtractor `yaml:"extractors"`
}

type nucleiDoc struct {
	ID   string               `yaml:"id"`
	Info nucleiInfo           `yaml:"info"`
	HTTP []nucleiRequestBlock `yaml:"http"`
	DNS  []nucleiDNSBlock     `yaml:"dns"`
	TCP  []nucleiTCPBlock     `yaml:"tcp"`
	SSL  []nucleiSSLBlock     `yaml:"ssl"`
}

// unsupportedFamilyHint names the Nuclei protocol block a document carries
// when the compatibility layer cannot lower it. Without it the operator sees
// the strict decoder's "field author not found in type templates.Info", which
// suggests a metadata problem when the real one is an unsupported protocol.
func unsupportedFamilyHint(data []byte) string {
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return ""
	}
	for _, f := range []struct{ key, needs string }{
		{"file", "a local-file target model"},
		{"javascript", "a JavaScript engine"},
		{"code", "a signed sandbox to run code"},
		{"headless", "a browser"},
		{"workflows", "workflow orchestration"},
		{"cloud", "cloud-provider credentials"},
		{"network", "raw network requests in templates"},
		{"websocket", "WebSocket requests in templates"},
	} {
		if _, ok := doc[f.key]; ok {
			return fmt.Sprintf("unsupported protocol block %q: it needs %s", f.key, f.needs)
		}
	}
	return ""
}

// parseNucleiCompat decodes the Nuclei subset leniently and lowers it to
// a native Template (not yet validated; callers run Validate). ok=false
// means the document has no `http:` blocks and is not Nuclei-shaped.
func parseNucleiCompat(data []byte) (Template, bool, error) {
	var doc nucleiDoc
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	if err := dec.Decode(&doc); err != nil {
		return Template{}, false, err
	}
	if len(doc.HTTP) == 0 && len(doc.DNS) == 0 && len(doc.TCP) == 0 && len(doc.SSL) == 0 {
		return Template{}, false, nil
	}
	// Nuclei corpus IDs mix case (CNVD-2017-03561, CVE-2021-...); the
	// native contract is lowercase-only, so compat documents normalize
	// here instead of relaxing the native rule for everyone.
	// Nuclei corpus uses severity "unknown" for unrated templates; the
	// native ladder has no such rung — compat documents map it to info.
	severity := strings.ToLower(strings.TrimSpace(doc.Info.Severity))
	if severity == "unknown" {
		severity = "info"
	}
	t := Template{
		compat: true,
		ID:     strings.ToLower(doc.ID),
		Info: Info{
			Name:        doc.Info.Name,
			Severity:    severity,
			Description: doc.Info.Description,
			CWE:         doc.Info.CWE,
			Remediation: doc.Info.Remediation,
			Tags:        []string(doc.Info.Tags),
		},
	}
	for _, block := range doc.HTTP {
		if len(block.Fuzzing) > 0 {
			return Template{}, false, fmt.Errorf("templates: %s: DAST/fuzzing http blocks are not supported (they need a fuzzing engine, not a fixed request)", strings.ToLower(doc.ID))
		}
		condition := block.MatchersCondition
		if condition == "" {
			condition = block.Condition
		}
		extractors := convertNucleiExtractors(block.Extractors)
		var bases []Request
		for _, p := range block.Path {
			bases = append(bases, Request{
				Method:     block.Method,
				Path:       p,
				Headers:    block.Headers,
				Body:       block.Body,
				Condition:  condition,
				Matchers:   append([]Matcher(nil), block.Matchers...),
				Extractors: extractors,
			})
		}
		// Raw requests (the other common Nuclei shape): parse the
		// method/target/headers/body out of the wire text.
		for _, raw := range block.Raw {
			method, p, headers, body, ok := parseRawRequest(raw)
			if !ok || p == "" {
				continue
			}
			merged := make(map[string]string, len(block.Headers)+len(headers))
			for k, v := range block.Headers {
				merged[k] = v
			}
			for k, v := range headers {
				merged[k] = v
			}
			bases = append(bases, Request{
				Method:     method,
				Path:       p,
				Headers:    merged,
				Body:       body,
				Condition:  condition,
				Matchers:   append([]Matcher(nil), block.Matchers...),
				Extractors: extractors,
			})
		}
		// Payload expansion (inline lists; file wordlists stay literal
		// values — see payloadCombos). Expansion is capped so a hostile
		// template cannot turn loading into a request explosion.
		payloadLists := make(map[string][]string, len(block.Payloads))
		for k, node := range block.Payloads {
			payloadLists[k] = payloadNodeValues(&node)
		}
		combos, perr := payloadCombos(payloadLists, block.Attack)
		if perr != nil {
			return Template{}, false, perr
		}
		if len(bases)*len(combos) > maxPayloadExpansion {
			return Template{}, false, fmt.Errorf("templates: %s: payload expansion %d exceeds cap %d", doc.ID, len(bases)*len(combos), maxPayloadExpansion)
		}
		for _, baseReq := range bases {
			for _, combo := range combos {
				t.Requests = append(t.Requests, substitutePayloads(baseReq, combo))
			}
		}
	}
	for _, block := range doc.DNS {
		condition := block.MatchersCondition
		if condition == "" {
			condition = block.Condition
		}
		t.Requests = append(t.Requests, Request{
			Protocol:      "dns",
			Path:          block.Name,
			DNSRecordType: block.Type,
			Condition:     condition,
			Matchers:      append([]Matcher(nil), block.Matchers...),
			Extractors:    convertNucleiExtractors(block.Extractors),
		})
	}
	for _, block := range doc.TCP {
		condition := block.MatchersCondition
		if condition == "" {
			condition = block.Condition
		}
		inputs := make([]TCPInput, 0, len(block.Inputs))
		for _, in := range block.Inputs {
			inputs = append(inputs, TCPInput{Data: in.Data, Hex: strings.EqualFold(in.Type, "hex"), Read: in.Read, Name: in.Name})
		}
		hosts := []string(block.Host)
		if len(hosts) == 0 {
			hosts = []string{"{{Hostname}}"}
		}
		var ports []string
		for _, p := range strings.Split(string(block.Port), ",") {
			if p = strings.TrimSpace(p); p != "" {
				ports = append(ports, p)
			}
		}
		if len(ports) == 0 {
			ports = []string{"{{Port}}"}
		}
		for _, h := range hosts {
			useTLS := strings.HasPrefix(h, "tls://")
			h = strings.TrimPrefix(h, "tls://")
			for _, port := range ports {
				addr := h
				if !strings.Contains(h, ":") {
					addr = h + ":" + port
				}
				t.Requests = append(t.Requests, Request{
					Protocol:   "tcp",
					TLS:        useTLS,
					Path:       addr,
					Inputs:     inputs,
					ReadSize:   block.ReadSize,
					Condition:  condition,
					Matchers:   rawParts(block.Matchers),
					Extractors: rawExtractorParts(convertNucleiExtractors(block.Extractors)),
				})
			}
		}
	}
	for _, block := range doc.SSL {
		condition := block.MatchersCondition
		if condition == "" {
			condition = block.Condition
		}
		addrs := []string(block.Address)
		if len(addrs) == 0 {
			addrs = []string{"{{Host}}:{{Port}}"}
		}
		for _, a := range addrs {
			t.Requests = append(t.Requests, Request{
				Protocol:      "ssl",
				Path:          a,
				TLSMinVersion: string(block.MinVersion),
				TLSMaxVersion: string(block.MaxVersion),
				Condition:     condition,
				Matchers:      rawParts(block.Matchers),
				Extractors:    rawExtractorParts(convertNucleiExtractors(block.Extractors)),
			})
		}
	}
	return t, true, nil
}

// rawParts maps raw-protocol response part names onto the single response
// haystack. raw/body/response all mean "the bytes the peer sent".
// raw/body/response all mean "the bytes the peer sent".
func rawParts(in []Matcher) []Matcher {
	out := make([]Matcher, len(in))
	copy(out, in)
	for i := range out {
		out[i].Part = rawPart(out[i].Part)
	}
	return out
}

func rawExtractorParts(in []Extractor) []Extractor {
	out := make([]Extractor, len(in))
	copy(out, in)
	for i := range out {
		out[i].Part = rawPart(out[i].Part)
	}
	return out
}

func rawPart(part string) string {
	switch strings.ToLower(part) {
	case "", "all", "raw", "body", "response":
		return "all"
	}
	return part
}

// splitDSLList splits a comma-separated DSL expression list at the top level
// only: commas inside parentheses, brackets or quotes stay.
func splitDSLList(expr string) []string {
	var out []string
	depth := 0
	var quote rune
	start := 0
	for i, r := range expr {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			}
		case r == '\'' || r == '"':
			quote = r
		case r == '(' || r == '[':
			depth++
		case r == ')' || r == ']':
			depth--
		case r == ',' && depth == 0:
			if part := strings.TrimSpace(expr[start:i]); part != "" {
				out = append(out, part)
			}
			start = i + 1
		}
	}
	if part := strings.TrimSpace(expr[start:]); part != "" {
		out = append(out, part)
	}
	if len(out) == 0 {
		return []string{expr}
	}
	return out
}

// convertNucleiExtractors lowers Nuclei extractor entries onto the native
// Extractor model: regex patterns become one extractor each, dsl/json/kval
// pass through, unnamed extractors get a stable internal name (they are
// legal in Nuclei and only used for display).
func convertNucleiExtractors(nes []nucleiExtractor) []Extractor {
	var extractors []Extractor
	for ei, ne := range nes {
		name := ne.Name
		if name == "" {
			name = "nuclei-extract-" + strconv.Itoa(ei)
		}
		switch strings.ToLower(ne.Type) {
		case "dsl":
			var exprs []string
			for _, e := range ne.DSL {
				// Nuclei DSL extractors sometimes list several
				// expressions comma-separated ("tls_version, cipher");
				// split at the top level only.
				exprs = append(exprs, splitDSLList(e)...)
			}
			extractors = append(extractors, Extractor{Type: "dsl", Name: name, DSL: exprs, Group: ne.Group, Part: ne.Part})
			continue
		case "json":
			extractors = append(extractors, Extractor{Type: "json", Name: name, JSON: ne.JSON, Group: ne.Group, Part: ne.Part})
			continue
		case "kval":
			extractors = append(extractors, Extractor{Type: "kval", Name: name, KVal: ne.KVal, Group: ne.Group, Part: ne.Part})
			continue
		case "xpath":
			extractors = append(extractors, Extractor{Type: "xpath", Name: name, XPath: ne.XPath, Group: ne.Group, Part: ne.Part})
			continue
		}
		if len(ne.Regex) == 0 {
			extractors = append(extractors, Extractor{Type: ne.Type, Name: name, Group: ne.Group})
			continue
		}
		for _, pat := range ne.Regex {
			extractors = append(extractors, Extractor{Type: "regex", Name: name, Regex: pat, Group: ne.Group, Part: ne.Part})
		}
	}
	return extractors
}

// payloadNodeValues extracts scalar payload values tolerantly: corpus
// payloads appear as scalars, string lists, and occasionally numbers —
// anything else is skipped rather than failing the whole template.
func payloadNodeValues(node *yaml.Node) []string {
	if node == nil {
		return nil
	}
	switch node.Kind {
	case yaml.ScalarNode:
		return []string{node.Value}
	case yaml.SequenceNode:
		var out []string
		for _, item := range node.Content {
			if item.Kind == yaml.ScalarNode {
				out = append(out, item.Value)
			}
		}
		return out
	}
	return nil
}

// maxPayloadExpansion bounds requests created from one block's payload
// combinations (paths × combos), so loading a template stays cheap and
// the gate's request budget remains the operator's control.
const maxPayloadExpansion = 2000

// payloadCombos expands inline payload lists per attack mode:
// sniper (default: vary one variable at a time, others at first value),
// pitchfork (zip lists in lockstep), clusterbomb (cartesian product).
// Single file-looking entries (helpers/wordlists/*.txt) are not resolved
// here — Parse has no filesystem context for them — and stay literal.
func payloadCombos(payloads map[string][]string, attack string) ([]map[string]string, error) {
	if len(payloads) == 0 {
		return []map[string]string{{}}, nil
	}
	keys := make([]string, 0, len(payloads))
	for k := range payloads {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	first := func(k string) string {
		if vs := payloads[k]; len(vs) > 0 {
			return vs[0]
		}
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(attack)) {
	case "", "sniper":
		var combos []map[string]string
		for _, k := range keys {
			for _, v := range payloads[k] {
				combo := make(map[string]string, len(keys))
				for _, other := range keys {
					combo[other] = first(other)
				}
				combo[k] = v
				combos = append(combos, combo)
			}
		}
		return combos, nil
	case "pitchfork":
		n := -1
		for _, k := range keys {
			if n == -1 || len(payloads[k]) < n {
				n = len(payloads[k])
			}
		}
		var combos []map[string]string
		for i := 0; i < n; i++ {
			combo := make(map[string]string, len(keys))
			for _, k := range keys {
				combo[k] = payloads[k][i]
			}
			combos = append(combos, combo)
		}
		return combos, nil
	case "batteringram":
		// Every position gets the SAME payload value at once (Nuclei's
		// mode). The round count is the longest list; a shorter list keeps
		// its last value.
		n := 0
		for _, k := range keys {
			if len(payloads[k]) > n {
				n = len(payloads[k])
			}
		}
		var combos []map[string]string
		for idx := 0; idx < n; idx++ {
			combo := make(map[string]string, len(keys))
			for _, k := range keys {
				vs := payloads[k]
				combo[k] = vs[min(idx, len(vs)-1)]
			}
			combos = append(combos, combo)
		}
		return combos, nil
	case "clusterbomb":
		combos := []map[string]string{{}}
		for _, k := range keys {
			var next []map[string]string
			for _, combo := range combos {
				for _, v := range payloads[k] {
					c := make(map[string]string, len(combo)+1)
					for kk, vv := range combo {
						c[kk] = vv
					}
					c[k] = v
					next = append(next, c)
				}
			}
			combos = next
			if len(combos) > maxPayloadExpansion {
				return nil, fmt.Errorf("templates: payload combinations exceed cap %d", maxPayloadExpansion)
			}
		}
		return combos, nil
	default:
		return nil, fmt.Errorf("templates: unsupported payload attack mode %q (sniper|pitchfork|clusterbomb|batteringram)", attack)
	}
}

func substitutePayloads(req Request, combo map[string]string) Request {
	if len(combo) == 0 {
		return req
	}
	sub := func(s string) string {
		for k, v := range combo {
			s = strings.ReplaceAll(s, "{{"+k+"}}", v)
		}
		return s
	}
	out := req
	out.Method = sub(req.Method)
	out.Path = sub(req.Path)
	out.Body = sub(req.Body)
	if len(req.Headers) > 0 {
		headers := make(map[string]string, len(req.Headers))
		for k, v := range req.Headers {
			headers[k] = sub(v)
		}
		out.Headers = headers
	}
	return out
}

// parseRawRequest splits a Nuclei `raw:` wire request into method,
// target, headers, and body. ok=false means the first line is not a
// recognizable request line.
func parseRawRequest(raw string) (method, path string, headers map[string]string, body string, ok bool) {
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	// Nuclei raw requests may open with directives (@timeout 20s,
	// @once, ...) before the request line; skip them.
	for len(lines) > 0 && strings.HasPrefix(strings.TrimSpace(lines[0]), "@") {
		lines = lines[1:]
	}
	if len(lines) == 0 {
		return "", "", nil, "", false
	}
	fields := strings.Fields(lines[0])
	if len(fields) < 2 {
		return "", "", nil, "", false
	}
	method, path = fields[0], fields[1]
	headers = map[string]string{}
	i := 1
	for ; i < len(lines); i++ {
		line := lines[i]
		if line == "" {
			i++
			break
		}
		k, v, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		headers[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	if i < len(lines) {
		body = strings.Join(lines[i:], "\n")
	}
	return method, path, headers, body, true
}
