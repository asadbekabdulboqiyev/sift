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
// clear error instead of silently mis-firing): DSL matchers/extractors,
// xpath/json/kval extractors, payload fuzzing, raw requests, workflows,
// and non-HTTP protocols (dns/tcp/file/headless/javascript/code). The
// lenient decode ignores Nuclei fields outside the subset (author,
// redirects, threads, ...) rather than rejecting the whole template.

import (
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// flexStringList accepts either a YAML sequence or a comma-separated
// scalar (Nuclei's info.tags appears in both shapes across the corpus).
type flexStringList []string

func (f *flexStringList) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.SequenceNode {
		var list []string
		if err := value.Decode(&list); err != nil {
			return err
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
	Group int      `yaml:"group"`
	Part  string   `yaml:"part"`
}

type nucleiRequestBlock struct {
	Method            string            `yaml:"method"`
	Path              []string          `yaml:"path"`
	Raw               []string          `yaml:"raw"`
	Headers           map[string]string `yaml:"headers"`
	Body              string            `yaml:"body"`
	MatchersCondition string            `yaml:"matchers-condition"`
	Condition         string            `yaml:"condition"`
	Matchers          []Matcher         `yaml:"matchers"`
	Extractors        []nucleiExtractor `yaml:"extractors"`
}

type nucleiDoc struct {
	ID   string               `yaml:"id"`
	Info nucleiInfo           `yaml:"info"`
	HTTP []nucleiRequestBlock `yaml:"http"`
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
	if len(doc.HTTP) == 0 {
		return Template{}, false, nil
	}
	// Nuclei corpus IDs mix case (CNVD-2017-03561, CVE-2021-...); the
	// native contract is lowercase-only, so compat documents normalize
	// here instead of relaxing the native rule for everyone.
	t := Template{
		ID: strings.ToLower(doc.ID),
		Info: Info{
			Name:        doc.Info.Name,
			Severity:    doc.Info.Severity,
			Description: doc.Info.Description,
			CWE:         doc.Info.CWE,
			Remediation: doc.Info.Remediation,
			Tags:        []string(doc.Info.Tags),
		},
	}
	for _, block := range doc.HTTP {
		condition := block.MatchersCondition
		if condition == "" {
			condition = block.Condition
		}
		var extractors []Extractor
		for ei, ne := range block.Extractors {
			name := ne.Name
			if name == "" {
				// Unnamed extractors are legal in Nuclei (display-only);
				// give them a stable internal name so native validation
				// (which feeds request chaining) accepts the block.
				name = "nuclei-extract-" + strconv.Itoa(ei)
			}
			switch strings.ToLower(ne.Type) {
			case "dsl":
				extractors = append(extractors, Extractor{Type: "dsl", Name: name, DSL: ne.DSL, Group: ne.Group, Part: ne.Part})
				continue
			case "json":
				extractors = append(extractors, Extractor{Type: "json", Name: name, JSON: ne.JSON, Group: ne.Group, Part: ne.Part})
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
		for _, p := range block.Path {
			t.Requests = append(t.Requests, Request{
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
			t.Requests = append(t.Requests, Request{
				Method:     method,
				Path:       p,
				Headers:    merged,
				Body:       body,
				Condition:  condition,
				Matchers:   append([]Matcher(nil), block.Matchers...),
				Extractors: extractors,
			})
		}
	}
	return t, true, nil
}

// parseRawRequest splits a Nuclei `raw:` wire request into method,
// target, headers, and body. ok=false means the first line is not a
// recognizable request line.
func parseRawRequest(raw string) (method, path string, headers map[string]string, body string, ok bool) {
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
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
