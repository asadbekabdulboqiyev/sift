package logicfuzz

// openapi.go - an OpenAPI 3.0 / Swagger 2 parser and the dependency graph it
// feeds.
//
// The parser reads JSON and YAML through the same path (YAML is decoded first,
// then normalised to JSON for the tag-driven decoder), resolves local $refs and
// keeps only what a sequence runner needs: method, path, parameters, request
// body fields and the id-like fields a response may return.
//
// BuildSequence turns that into a deterministic order - authentication first,
// then state setup, then the financial action - with explicit dependencies.
// No model, no randomness: the same spec always produces the same sequence.

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// StepClass is an operation's role in the sequence.
type StepClass string

// The sequence classes, in execution order.
const (
	ClassAuth      StepClass = "auth"      // obtain a session/token
	ClassSetup     StepClass = "setup"     // create state: user, card, account
	ClassFinancial StepClass = "financial" // move money: the action under test
	ClassOther     StepClass = "other"     // read-only or unrecognised
)

// Field is one request-body property.
type Field struct {
	Name string `json:"name"`
	Type string `json:"type,omitempty"`
}

// Operation is one method+path pair from the spec.
type Operation struct {
	Method         string    `json:"method"`
	Path           string    `json:"path"`
	OperationID    string    `json:"operation_id,omitempty"`
	Class          StepClass `json:"class"`
	Auth           bool      `json:"auth"`
	PathParams     []string  `json:"path_params,omitempty"`
	QueryParams    []string  `json:"query_params,omitempty"`
	BodyFields     []Field   `json:"body_fields,omitempty"`
	AmountFields   []string  `json:"amount_fields,omitempty"`
	IDFields       []string  `json:"id_fields,omitempty"`
	ResponseFields []string  `json:"response_fields,omitempty"`
}

// Spec is the parsed document.
type Spec struct {
	Title      string      `json:"title"`
	Version    string      `json:"version"`
	Server     string      `json:"server,omitempty"`
	Operations []Operation `json:"operations"`
}

// Step is one node of the execution sequence.
type Step struct {
	Index     int               `json:"index"`
	Operation Operation         `json:"operation"`
	DependsOn []int             `json:"depends_on,omitempty"`
	Bindings  map[string]string `json:"bindings,omitempty"` // path param -> session key
}

// -----------------------------------------------------------------------------
// Raw document shapes (only the members the runner uses)
// -----------------------------------------------------------------------------

type rawSpec struct {
	OpenAPI             string                 `json:"openapi"`
	Swagger             string                 `json:"swagger"`
	Info                rawInfo                `json:"info"`
	Servers             []rawServer            `json:"servers"`
	Host                string                 `json:"host"`
	BasePath            string                 `json:"basePath"`
	Schemes             []string               `json:"schemes"`
	Security            []map[string][]string  `json:"security"`
	Paths               map[string]rawPathItem `json:"paths"`
	Components          rawComponents          `json:"components"`
	Definitions         map[string]rawSchema   `json:"definitions"`
	SecurityDefinitions map[string]any         `json:"securityDefinitions"`
}

type rawInfo struct {
	Title   string `json:"title"`
	Version string `json:"version"`
}

type rawServer struct {
	URL string `json:"url"`
}

type rawComponents struct {
	Schemas         map[string]rawSchema `json:"schemas"`
	SecuritySchemes map[string]any       `json:"securitySchemes"`
}

type rawPathItem struct {
	Parameters []rawParam `json:"parameters"`
	Get        *rawOp     `json:"get"`
	Post       *rawOp     `json:"post"`
	Put        *rawOp     `json:"put"`
	Patch      *rawOp     `json:"patch"`
	Delete     *rawOp     `json:"delete"`
	Head       *rawOp     `json:"head"`
	Options    *rawOp     `json:"options"`
}

type rawOp struct {
	OperationID string                 `json:"operationId"`
	Tags        []string               `json:"tags"`
	Security    json.RawMessage        `json:"security"`
	Parameters  []rawParam             `json:"parameters"`
	RequestBody *rawRequestBody        `json:"requestBody"`
	Responses   map[string]rawResponse `json:"responses"`
}

type rawRequestBody struct {
	Content map[string]rawMediaType `json:"content"`
}

type rawMediaType struct {
	Schema rawSchema `json:"schema"`
}

type rawParam struct {
	Name     string    `json:"name"`
	In       string    `json:"in"`
	Required bool      `json:"required"`
	Type     string    `json:"type"` // Swagger 2
	Schema   rawSchema `json:"schema"`
}

type rawResponse struct {
	Content map[string]rawMediaType `json:"content"`
	Schema  rawSchema               `json:"schema"` // Swagger 2
}

type rawSchema struct {
	Ref        string               `json:"$ref"`
	Type       string               `json:"type"`
	Properties map[string]rawSchema `json:"properties"`
	Items      *rawSchema           `json:"items"`
	AllOf      []rawSchema          `json:"allOf"`
}

// decodeSpec turns JSON or YAML into the raw shapes through one path.
func decodeSpec(raw []byte, out any) error {
	var generic any
	if err := yaml.Unmarshal(raw, &generic); err != nil {
		return fmt.Errorf("spec: not JSON or YAML: %w", err)
	}
	// yaml.v3 already uses map[string]any for string keys; the round trip
	// through JSON gives the tag-driven decoder exactly one input shape.
	data, err := json.Marshal(generic)
	if err != nil {
		return fmt.Errorf("spec: normalise: %w", err)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("spec: decode: %w", err)
	}
	return nil
}

// ParseSpec parses an OpenAPI 3.0 or Swagger 2 document in JSON or YAML.
func ParseSpec(raw []byte) (*Spec, error) {
	var doc rawSpec
	if err := decodeSpec(raw, &doc); err != nil {
		return nil, err
	}
	if doc.OpenAPI == "" && doc.Swagger == "" {
		return nil, fmt.Errorf("spec: neither openapi nor swagger version is present")
	}
	if len(doc.Paths) == 0 {
		return nil, fmt.Errorf("spec: no paths")
	}
	defs := map[string]rawSchema{}
	for k, v := range doc.Definitions {
		defs["#/definitions/"+k] = v
	}
	for k, v := range doc.Components.Schemas {
		defs["#/components/schemas/"+k] = v
	}
	spec := &Spec{
		Title:   doc.Info.Title,
		Version: firstNonEmpty(doc.OpenAPI, doc.Swagger),
		Server:  serverURL(doc),
	}
	globalAuth := len(doc.Security) > 0 || len(doc.Components.SecuritySchemes) > 0 || len(doc.SecurityDefinitions) > 0

	paths := make([]string, 0, len(doc.Paths))
	for p := range doc.Paths {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, path := range paths {
		item := doc.Paths[path]
		for _, m := range []struct {
			method string
			op     *rawOp
		}{
			{"GET", item.Get}, {"POST", item.Post}, {"PUT", item.Put},
			{"PATCH", item.Patch}, {"DELETE", item.Delete},
		} {
			if m.op == nil {
				continue
			}
			spec.Operations = append(spec.Operations, buildOperation(m.method, path, m.op, item.Parameters, globalAuth, defs))
		}
	}
	if len(spec.Operations) == 0 {
		return nil, fmt.Errorf("spec: no supported operations (GET/POST/PUT/PATCH/DELETE)")
	}
	return spec, nil
}

func serverURL(doc rawSpec) string {
	if len(doc.Servers) > 0 && doc.Servers[0].URL != "" {
		return doc.Servers[0].URL
	}
	if doc.Host != "" {
		scheme := "https"
		if len(doc.Schemes) > 0 {
			scheme = doc.Schemes[0]
		}
		return scheme + "://" + doc.Host + strings.TrimSuffix(doc.BasePath, "/")
	}
	return ""
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

var pathParamRe = regexp.MustCompile(`\{([^}]+)\}`)

func buildOperation(method, path string, op *rawOp, pathParams []rawParam, globalAuth bool, defs map[string]rawSchema) Operation {
	o := Operation{Method: method, Path: path, OperationID: op.OperationID}
	o.Auth = globalAuth
	if len(op.Security) > 0 {
		// An explicit security member wins: [] means "this endpoint is public".
		var reqs []map[string][]string
		if err := json.Unmarshal(op.Security, &reqs); err == nil {
			o.Auth = len(reqs) > 0
		}
	}
	for _, m := range pathParamRe.FindAllStringSubmatch(path, -1) {
		o.PathParams = append(o.PathParams, m[1])
	}
	params := append(append([]rawParam{}, pathParams...), op.Parameters...)
	for _, p := range params {
		switch p.In {
		case "query":
			o.QueryParams = append(o.QueryParams, p.Name)
		case "body": // Swagger 2
			o.addSchemaFields(p.Schema, defs, 0)
		}
	}
	if op.RequestBody != nil {
		if mt, ok := op.RequestBody.Content["application/json"]; ok {
			o.addSchemaFields(mt.Schema, defs, 0)
		}
	}
	// Response id-like fields, from every 2xx response.
	statuses := make([]string, 0, len(op.Responses))
	for code := range op.Responses {
		statuses = append(statuses, code)
	}
	sort.Strings(statuses)
	for _, code := range statuses {
		if !strings.HasPrefix(code, "2") {
			continue
		}
		resp := op.Responses[code]
		schema := resp.Schema
		if mt, ok := resp.Content["application/json"]; ok {
			schema = mt.Schema
		}
		for name := range flattenProperties(schema, defs, 0) {
			if isIDLike(name) || isTokenLike(name) {
				o.ResponseFields = appendUnique(o.ResponseFields, name)
			}
		}
	}
	o.Class = classifyOperation(o)
	return o
}

// addSchemaFields records the top-level properties of a request body schema.
func (o *Operation) addSchemaFields(schema rawSchema, defs map[string]rawSchema, depth int) {
	for name, prop := range flattenProperties(schema, defs, depth) {
		typ := prop.Type
		o.BodyFields = append(o.BodyFields, Field{Name: name, Type: typ})
		if isAmountLike(name) {
			o.AmountFields = appendUnique(o.AmountFields, name)
		}
		if isIDLike(name) {
			o.IDFields = appendUnique(o.IDFields, name)
		}
	}
	sort.Slice(o.BodyFields, func(i, j int) bool { return o.BodyFields[i].Name < o.BodyFields[j].Name })
}

// flattenProperties resolves $ref/allOf and returns the top-level properties.
func flattenProperties(schema rawSchema, defs map[string]rawSchema, depth int) map[string]rawSchema {
	out := map[string]rawSchema{}
	if depth > 6 {
		return out
	}
	if schema.Ref != "" {
		if target, ok := defs[schema.Ref]; ok {
			for k, v := range flattenProperties(target, defs, depth+1) {
				out[k] = v
			}
		}
		return out
	}
	for _, part := range schema.AllOf {
		for k, v := range flattenProperties(part, defs, depth+1) {
			out[k] = v
		}
	}
	for k, v := range schema.Properties {
		out[k] = v
	}
	return out
}

func appendUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

var (
	amountRe = regexp.MustCompile(`(?i)(amount|value|total|price|sum|balance|credit|debit|fee)`)
	idRe     = regexp.MustCompile(`(?i)(^id$|_id$|^(account|card|user|wallet|invoice|transaction|order|payment)$)`)
	tokenRe  = regexp.MustCompile(`(?i)(token|session|jwt|auth|secret)`)
)

func isAmountLike(name string) bool { return amountRe.MatchString(name) }
func isIDLike(name string) bool     { return idRe.MatchString(name) }
func isTokenLike(name string) bool  { return tokenRe.MatchString(name) }

var (
	authPathRe      = regexp.MustCompile(`(?i)(login|log-in|signin|sign-in|token|auth|session|otp)`)
	financialPathRe = regexp.MustCompile(`(?i)(transfer|payment|/pay\b|spend|withdraw|charge|refund|transaction|checkout|purchase|debit|credit)`)
	setupPathRe     = regexp.MustCompile(`(?i)(register|signup|sign-up|create|users?|accounts?|cards?|wallets?|beneficiar)`)
)

// classifyOperation assigns the sequence role from the path, the method and
// the operation id.
func classifyOperation(o Operation) StepClass {
	text := o.Path + " " + o.OperationID
	switch {
	case authPathRe.MatchString(text):
		return ClassAuth
	case financialPathRe.MatchString(text):
		return ClassFinancial
	case o.Method == "POST" || o.Method == "PUT" || o.Method == "PATCH" || o.Method == "DELETE" || setupPathRe.MatchString(text):
		return ClassSetup
	}
	return ClassOther
}

// BuildSequence orders the operations auth -> setup -> financial and records
// the dependencies: every step depends on every earlier step of a prior class.
// Other (read-only) operations are left out: they add traffic but no state.
func BuildSequence(spec *Spec) []Step {
	if spec == nil {
		return nil
	}
	var auth, setup, financial []Operation
	for _, o := range spec.Operations {
		switch o.Class {
		case ClassAuth:
			auth = append(auth, o)
		case ClassSetup:
			setup = append(setup, o)
		case ClassFinancial:
			financial = append(financial, o)
		}
	}
	less := func(list []Operation) {
		sort.SliceStable(list, func(i, j int) bool {
			if list[i].Path != list[j].Path {
				return list[i].Path < list[j].Path
			}
			return list[i].Method < list[j].Method
		})
	}
	less(auth)
	less(financial)
	setup = orderSetup(setup)

	ordered := append(append(append([]Operation{}, auth...), setup...), financial...)
	steps := make([]Step, len(ordered))
	for i, o := range ordered {
		step := Step{Index: i, Operation: o, Bindings: bindingsFor(o, steps[:i])}
		for j := 0; j < i; j++ {
			prior := ordered[j]
			if classRank(prior.Class) < classRank(o.Class) || (prior.Class == o.Class && providesFor(o, prior)) {
				step.DependsOn = append(step.DependsOn, j)
			}
		}
		steps[i] = step
	}
	return steps
}

// classRank is the execution order of the classes.
func classRank(c StepClass) int {
	switch c {
	case ClassAuth:
		return 0
	case ClassSetup:
		return 1
	case ClassFinancial:
		return 2
	}
	return 3
}

// normalizedField strips separators and lowercases: accountId and account_id
// name the same value on the wire.
func normalizedField(s string) string {
	return strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(s))
}

// providesFor reports whether provider returns a value the consumer's path
// parameter can bind to.
func providesFor(consumer, provider Operation) bool {
	for _, p := range consumer.PathParams {
		want := normalizedField(p)
		for _, f := range provider.ResponseFields {
			if normalizedField(f) == want {
				return true
			}
		}
	}
	return false
}

// orderSetup topologically sorts the setup operations so a creator runs before
// anything that binds its created id. Ties keep the (path, method) order, so
// the result is deterministic, and a dependency cycle falls back to that order.
func orderSetup(list []Operation) []Operation {
	n := len(list)
	needs := make([]map[int]bool, n)
	for i := range list {
		for j := range list {
			if i != j && providesFor(list[i], list[j]) {
				if needs[i] == nil {
					needs[i] = map[int]bool{}
				}
				needs[i][j] = true
			}
		}
	}
	done := make([]bool, n)
	var out []Operation
	for len(out) < n {
		progress := false
		for i := 0; i < n; i++ {
			if done[i] {
				continue
			}
			ready := true
			for j := range needs[i] {
				if !done[j] {
					ready = false
					break
				}
			}
			if ready {
				done[i] = true
				out = append(out, list[i])
				progress = true
				break
			}
		}
		if !progress {
			// Cycle: keep the remaining sorted order.
			for i := 0; i < n; i++ {
				if !done[i] {
					out = append(out, list[i])
					done[i] = true
				}
			}
		}
	}
	return out
}

// bindingsFor maps each path parameter to the session key that should fill it:
// a previously captured response field with the same name (or the parameter
// name plus "_id"), falling back to "id".
func bindingsFor(o Operation, prior []Step) map[string]string {
	captured := map[string]bool{}
	for _, s := range prior {
		for _, f := range s.Operation.ResponseFields {
			captured[f] = true
		}
	}
	var out map[string]string
	for _, p := range o.PathParams {
		key := ""
		for _, candidate := range []string{p, p + "_id", strings.TrimSuffix(p, "Id") + "_id", "id"} {
			if captured[candidate] {
				key = candidate
				break
			}
		}
		if key == "" {
			key = "id"
		}
		if out == nil {
			out = map[string]string{}
		}
		out[p] = key
	}
	return out
}

// FinancialSteps returns the indices of the financial operations in a sequence.
func FinancialSteps(steps []Step) []int {
	var out []int
	for _, s := range steps {
		if s.Operation.Class == ClassFinancial {
			out = append(out, s.Index)
		}
	}
	return out
}
