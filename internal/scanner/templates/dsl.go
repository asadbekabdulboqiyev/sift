package templates

// dsl.go — a safe subset of the Nuclei DSL matcher language.
//
// Nuclei templates express matchers as expressions over response
// variables (`status_code == 200 && contains(body, "ok")`). Implementing
// the full DSL (dozens of functions, JavaScript-flavored semantics) is
// out of scope; this evaluator covers the constructs the corpus
// actually uses most — comparisons, boolean logic, arithmetic,
// contains/contains_any/contains_all, regex, len, to_lower/to_upper,
// trim, starts_with/ends_with, replace, and compare_versions — over an
// explicit variable environment. Unknown functions or variables fail
// the evaluation (matcher does not fire) instead of guessing: a DSL
// type we cannot evaluate must never silently pass.
//
// Values are float64 (numbers), string, or bool. No code execution, no
// reflection over host state: the environment is built by the runner
// from the response being matched.

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode"
)

// dslEnv is everything an expression may reference for one response.
type dslEnv struct {
	StatusCode    int
	Body          string
	Header        string
	ContentType   string
	ContentLength int
	DurationSec   float64
	Scheme        string
	Host          string
	Port          string
	// Bodies/Headers hold every response body/header-dump of this
	// template run in execution order (current response last), enabling
	// body_N/header_N part and variable references.
	Bodies  []string
	Headers []string
	// Interactions holds OAST callback protocols captured for this
	// template (local listener; see oast.go).
	Interactions []string
	// InteractionRequests holds "METHOD host/path" lines for captured
	// OAST interactions (the interactsh_request part).
	InteractionRequests []string
	Path                string
	Vars                map[string]string
	// All is the combined header+body haystack for this response (computed
	// once by the runner); Lower caches lowercased views for
	// case-insensitive matchers. Both are optional: zero values fall back
	// to recomputing.
	All   string
	Lower *lowerCache
}

// lowerCache memoizes lowercased haystacks within one response so several
// case-insensitive matchers do not each rescan and reallocate the same text.
type lowerCache struct{ m map[string]string }

func (c *lowerCache) get(key, s string) string {
	if c == nil {
		return strings.ToLower(s)
	}
	if v, ok := c.m[key]; ok {
		return v
	}
	v := strings.ToLower(s)
	if c.m == nil {
		c.m = make(map[string]string, 3)
	}
	c.m[key] = v
	return v
}

type dslKind int

const (
	dslNum dslKind = iota
	dslStr
	dslBool
	dslVar
	dslCall
	dslNot
	dslBinary
)

type dslNode struct {
	kind  dslKind
	num   float64
	str   string
	b     bool
	name  string // variable or function name
	op    string
	args  []*dslNode
	left  *dslNode
	right *dslNode
}

// --- lexer ---

type dslTokKind int

const (
	tEOF dslTokKind = iota
	tNum
	tStr
	tIdent
	tOp
)

type dslToken struct {
	kind dslTokKind
	text string
	num  float64
}

func lexDSL(input string) ([]dslToken, error) {
	var toks []dslToken
	i := 0
	for i < len(input) {
		c := input[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '"' || c == '\'':
			quote := c
			i++
			var sb strings.Builder
			closed := false
			for i < len(input) {
				if input[i] == '\\' && i+1 < len(input) {
					switch input[i+1] {
					case 'n':
						sb.WriteByte('\n')
					case 't':
						sb.WriteByte('\t')
					case 'r':
						sb.WriteByte('\r')
					default:
						sb.WriteByte(input[i+1])
					}
					i += 2
					continue
				}
				if input[i] == quote {
					closed = true
					i++
					break
				}
				sb.WriteByte(input[i])
				i++
			}
			if !closed {
				return nil, fmt.Errorf("unterminated string")
			}
			toks = append(toks, dslToken{kind: tStr, text: sb.String()})
		case c >= '0' && c <= '9' || (c == '.' && i+1 < len(input) && input[i+1] >= '0' && input[i+1] <= '9'):
			j := i
			for j < len(input) && (input[j] >= '0' && input[j] <= '9' || input[j] == '.') {
				j++
			}
			text := input[i:j]
			f, err := strconv.ParseFloat(text, 64)
			if err != nil {
				return nil, fmt.Errorf("bad number %q", text)
			}
			toks = append(toks, dslToken{kind: tNum, text: text, num: f})
			i = j
		case c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
			j := i
			for j < len(input) && (input[j] == '_' || input[j] >= 'a' && input[j] <= 'z' || input[j] >= 'A' && input[j] <= 'Z' || input[j] >= '0' && input[j] <= '9') {
				j++
			}
			toks = append(toks, dslToken{kind: tIdent, text: input[i:j]})
			i = j
		default:
			two := ""
			if i+1 < len(input) {
				two = input[i : i+2]
			}
			switch two {
			case "==", "!=", ">=", "<=", "&&", "||":
				toks = append(toks, dslToken{kind: tOp, text: two})
				i += 2
				continue
			}
			if strings.ContainsRune("><!+-*/%(),", rune(c)) {
				toks = append(toks, dslToken{kind: tOp, text: string(c)})
				i++
				continue
			}
			return nil, fmt.Errorf("unexpected character %q", c)
		}
	}
	toks = append(toks, dslToken{kind: tEOF})
	return toks, nil
}

// --- parser ---

type dslParser struct {
	toks []dslToken
	pos  int
}

func (p *dslParser) peek() dslToken { return p.toks[p.pos] }
func (p *dslParser) next() dslToken { t := p.toks[p.pos]; p.pos++; return t }

func (p *dslParser) expectOp(op string) error {
	t := p.next()
	if t.kind != tOp || t.text != op {
		return fmt.Errorf("expected %q, got %q", op, t.text)
	}
	return nil
}

func parseDSL(input string) (*dslNode, error) {
	toks, err := lexDSL(input)
	if err != nil {
		return nil, err
	}
	p := &dslParser{toks: toks}
	node, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.peek().kind != tEOF {
		return nil, fmt.Errorf("trailing tokens at %q", p.peek().text)
	}
	return node, nil
}

func (p *dslParser) parseOr() (*dslNode, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tOp && p.peek().text == "||" {
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = &dslNode{kind: dslBinary, op: "||", left: left, right: right}
	}
	return left, nil
}

func (p *dslParser) parseAnd() (*dslNode, error) {
	left, err := p.parseComparison()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tOp && p.peek().text == "&&" {
		p.next()
		right, err := p.parseComparison()
		if err != nil {
			return nil, err
		}
		left = &dslNode{kind: dslBinary, op: "&&", left: left, right: right}
	}
	return left, nil
}

func (p *dslParser) parseComparison() (*dslNode, error) {
	left, err := p.parseAdditive()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tOp {
		switch p.peek().text {
		case "==", "!=", ">=", "<=", ">", "<":
			op := p.next().text
			right, err := p.parseAdditive()
			if err != nil {
				return nil, err
			}
			left = &dslNode{kind: dslBinary, op: op, left: left, right: right}
		default:
			return left, nil
		}
	}
	return left, nil
}

func (p *dslParser) parseAdditive() (*dslNode, error) {
	left, err := p.parseMultiplicative()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tOp && (p.peek().text == "+" || p.peek().text == "-") {
		op := p.next().text
		right, err := p.parseMultiplicative()
		if err != nil {
			return nil, err
		}
		left = &dslNode{kind: dslBinary, op: op, left: left, right: right}
	}
	return left, nil
}

func (p *dslParser) parseMultiplicative() (*dslNode, error) {
	left, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tOp && (p.peek().text == "*" || p.peek().text == "/" || p.peek().text == "%") {
		op := p.next().text
		right, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		left = &dslNode{kind: dslBinary, op: op, left: left, right: right}
	}
	return left, nil
}

func (p *dslParser) parseUnary() (*dslNode, error) {
	if p.peek().kind == tOp && p.peek().text == "!" {
		p.next()
		inner, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return &dslNode{kind: dslNot, left: inner}, nil
	}
	if p.peek().kind == tOp && p.peek().text == "-" {
		p.next()
		inner, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return &dslNode{kind: dslBinary, op: "*", left: &dslNode{kind: dslNum, num: -1}, right: inner}, nil
	}
	return p.parsePrimary()
}

func (p *dslParser) parsePrimary() (*dslNode, error) {
	t := p.next()
	switch t.kind {
	case tNum:
		return &dslNode{kind: dslNum, num: t.num}, nil
	case tStr:
		return &dslNode{kind: dslStr, str: t.text}, nil
	case tIdent:
		if t.text == "true" {
			return &dslNode{kind: dslBool, b: true}, nil
		}
		if t.text == "false" {
			return &dslNode{kind: dslBool, b: false}, nil
		}
		if p.peek().kind == tOp && p.peek().text == "(" {
			p.next()
			var args []*dslNode
			emptyParens := p.peek().kind == tOp && p.peek().text == ")"
			if !emptyParens {
				for {
					arg, err := p.parseOr()
					if err != nil {
						return nil, err
					}
					args = append(args, arg)
					if p.peek().kind == tOp && p.peek().text == "," {
						p.next()
						continue
					}
					break
				}
			}
			if err := p.expectOp(")"); err != nil {
				return nil, err
			}
			return &dslNode{kind: dslCall, name: t.text, args: args}, nil
		}
		return &dslNode{kind: dslVar, name: t.text}, nil
	case tOp:
		if t.text == "(" {
			inner, err := p.parseOr()
			if err != nil {
				return nil, err
			}
			if err := p.expectOp(")"); err != nil {
				return nil, err
			}
			return inner, nil
		}
	}
	return nil, fmt.Errorf("unexpected token %q", t.text)
}

// --- evaluator ---

type dslValue struct {
	num float64
	str string
	b   bool
	typ byte // 'n', 's', 'b'
}

func numVal(f float64) dslValue { return dslValue{num: f, typ: 'n'} }
func strVal(s string) dslValue  { return dslValue{str: s, typ: 's'} }
func boolVal(b bool) dslValue   { return dslValue{b: b, typ: 'b'} }
func (v dslValue) truthy() bool {
	switch v.typ {
	case 'b':
		return v.b
	case 'n':
		return v.num != 0
	default:
		return v.str != "" && !strings.EqualFold(v.str, "false")
	}
}
func (v dslValue) toString() string {
	switch v.typ {
	case 'n':
		return strconv.FormatFloat(v.num, 'f', -1, 64)
	case 'b':
		return strconv.FormatBool(v.b)
	default:
		return v.str
	}
}
func (v dslValue) toNumber() (float64, bool) {
	if v.typ == 'n' {
		return v.num, true
	}
	f, err := strconv.ParseFloat(strings.TrimSpace(v.str), 64)
	return f, err == nil
}

func evalDSL(n *dslNode, env dslEnv) (dslValue, error) {
	switch n.kind {
	case dslNum:
		return numVal(n.num), nil
	case dslStr:
		return strVal(n.str), nil
	case dslBool:
		return boolVal(n.b), nil
	case dslVar:
		return dslVarValue(n.name, env)
	case dslNot:
		v, err := evalDSL(n.left, env)
		if err != nil {
			return dslValue{}, err
		}
		return boolVal(!v.truthy()), nil
	case dslCall:
		return evalDSLCall(n, env)
	case dslBinary:
		return evalDSLBinary(n, env)
	}
	return dslValue{}, fmt.Errorf("bad node")
}

func dslVarValue(name string, env dslEnv) (dslValue, error) {
	switch name {
	case "status_code":
		return numVal(float64(env.StatusCode)), nil
	case "body":
		return strVal(env.Body), nil
	case "header":
		return strVal(env.Header), nil
	case "content_length":
		return numVal(float64(env.ContentLength)), nil
	case "content_type":
		return strVal(env.ContentType), nil
	case "duration":
		return numVal(env.DurationSec), nil
	case "scheme":
		return strVal(env.Scheme), nil
	case "host":
		return strVal(env.Host), nil
	case "port":
		return strVal(env.Port), nil
	case "path":
		return strVal(env.Path), nil
	case "interactsh_protocol":
		return strVal(strings.Join(env.Interactions, "\n")), nil
	case "interactsh_request":
		return strVal(strings.Join(env.InteractionRequests, "\n")), nil
	}
	if isIndexedPart(name) {
		idx := indexedPartIndex(name)
		if strings.HasPrefix(name, "body_") {
			if idx >= 1 && idx <= len(env.Bodies) {
				return strVal(env.Bodies[idx-1]), nil
			}
			return strVal(""), nil
		}
		if idx >= 1 && idx <= len(env.Headers) {
			return strVal(env.Headers[idx-1]), nil
		}
		return strVal(""), nil
	}
	if env.Vars != nil {
		if v, ok := env.Vars[name]; ok {
			return strVal(v), nil
		}
	}
	return dslValue{}, fmt.Errorf("unknown variable %q", name)
}

func evalDSLBinary(n *dslNode, env dslEnv) (dslValue, error) {
	switch n.op {
	case "&&":
		left, err := evalDSL(n.left, env)
		if err != nil {
			return dslValue{}, err
		}
		if !left.truthy() {
			return boolVal(false), nil
		}
		right, err := evalDSL(n.right, env)
		if err != nil {
			return dslValue{}, err
		}
		return boolVal(right.truthy()), nil
	case "||":
		left, err := evalDSL(n.left, env)
		if err != nil {
			return dslValue{}, err
		}
		if left.truthy() {
			return boolVal(true), nil
		}
		right, err := evalDSL(n.right, env)
		if err != nil {
			return dslValue{}, err
		}
		return boolVal(right.truthy()), nil
	}
	left, err := evalDSL(n.left, env)
	if err != nil {
		return dslValue{}, err
	}
	right, err := evalDSL(n.right, env)
	if err != nil {
		return dslValue{}, err
	}
	switch n.op {
	case "+", "-", "*", "/", "%":
		lf, lok := left.toNumber()
		rf, rok := right.toNumber()
		if !lok || !rok {
			return dslValue{}, fmt.Errorf("arithmetic on non-number")
		}
		switch n.op {
		case "+":
			return numVal(lf + rf), nil
		case "-":
			return numVal(lf - rf), nil
		case "*":
			return numVal(lf * rf), nil
		case "/":
			if rf == 0 {
				return dslValue{}, fmt.Errorf("division by zero")
			}
			return numVal(lf / rf), nil
		case "%":
			// The divisor is the truncated integer, not the float: 0.5 is
			// non-zero as a float but int64(0.5) is 0, and x % 0 panics.
			li, ri := int64(lf), int64(rf)
			if ri == 0 {
				return dslValue{}, fmt.Errorf("modulo by zero")
			}
			return numVal(float64(li % ri)), nil
		}
	case "==", "!=", ">", "<", ">=", "<=":
		return boolVal(compareDSL(left, right, n.op)), nil
	}
	return dslValue{}, fmt.Errorf("unknown operator %q", n.op)
}

func compareDSL(left, right dslValue, op string) bool {
	if lf, lok := left.toNumber(); lok {
		if rf, rok := right.toNumber(); rok {
			switch op {
			case "==":
				return lf == rf
			case "!=":
				return lf != rf
			case ">":
				return lf > rf
			case "<":
				return lf < rf
			case ">=":
				return lf >= rf
			case "<=":
				return lf <= rf
			}
		}
	}
	ls, rs := left.toString(), right.toString()
	switch op {
	case "==":
		return ls == rs
	case "!=":
		return ls != rs
	case ">":
		return ls > rs
	case "<":
		return ls < rs
	case ">=":
		return ls >= rs
	case "<=":
		return ls <= rs
	}
	return false
}

var dslRegexCache sync.Map // string -> *regexp.Regexp (or error string)

func dslCompileRegex(pattern string) (*regexp.Regexp, error) {
	if v, ok := dslRegexCache.Load(pattern); ok {
		switch cached := v.(type) {
		case *regexp.Regexp:
			return cached, nil
		case string:
			return nil, fmt.Errorf("%s", cached)
		}
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		dslRegexCache.Store(pattern, err.Error())
		return nil, err
	}
	dslRegexCache.Store(pattern, re)
	return re, nil
}

func evalDSLCall(n *dslNode, env dslEnv) (dslValue, error) {
	args := make([]dslValue, 0, len(n.args))
	for _, a := range n.args {
		v, err := evalDSL(a, env)
		if err != nil {
			return dslValue{}, err
		}
		args = append(args, v)
	}
	strArg := func(i int) string {
		if i >= len(args) {
			return ""
		}
		return args[i].toString()
	}
	switch n.name {
	case "contains", "contains_any":
		if len(args) < 2 {
			return dslValue{}, fmt.Errorf("%s needs at least 2 arguments", n.name)
		}
		haystack := strArg(0)
		for i := 1; i < len(args); i++ {
			if strings.Contains(haystack, strArg(i)) {
				return boolVal(true), nil
			}
		}
		return boolVal(false), nil
	case "contains_all":
		if len(args) < 2 {
			return dslValue{}, fmt.Errorf("contains_all needs at least 2 arguments")
		}
		haystack := strArg(0)
		for i := 1; i < len(args); i++ {
			if !strings.Contains(haystack, strArg(i)) {
				return boolVal(false), nil
			}
		}
		return boolVal(true), nil
	case "regex":
		if len(args) < 2 {
			return dslValue{}, fmt.Errorf("regex needs pattern and text")
		}
		re, err := dslCompileRegex(strArg(0))
		if err != nil {
			return dslValue{}, err
		}
		return boolVal(re.MatchString(strArg(1))), nil
	case "len":
		if len(args) < 1 {
			return dslValue{}, fmt.Errorf("len needs 1 argument")
		}
		return numVal(float64(len([]rune(strArg(0))))), nil
	case "to_lower", "tolower":
		return strVal(strings.ToLower(strArg(0))), nil
	case "to_upper", "toupper":
		return strVal(strings.ToUpper(strArg(0))), nil
	case "trim":
		return strVal(strings.TrimSpace(strArg(0))), nil
	case "starts_with", "startswith", "startsWith":
		return boolVal(strings.HasPrefix(strArg(0), strArg(1))), nil
	case "ends_with", "endswith", "endsWith":
		return boolVal(strings.HasSuffix(strArg(0), strArg(1))), nil
	case "replace":
		if len(args) < 3 {
			return dslValue{}, fmt.Errorf("replace needs 3 arguments")
		}
		return strVal(strings.ReplaceAll(strArg(0), strArg(1), strArg(2))), nil
	case "compare_versions":
		return boolVal(evalCompareVersions(args)), nil
	}
	return dslValue{}, fmt.Errorf("unsupported DSL function %q", n.name)
}

// evalCompareVersions supports compare_versions(v, op, other) and the
// two-argument compare_versions(v, ">=1.2") form.
func evalCompareVersions(args []dslValue) bool {
	if len(args) < 2 {
		return false
	}
	v := args[0].toString()
	op, other := "", ""
	if len(args) >= 3 {
		op, other = strings.TrimSpace(args[1].toString()), args[2].toString()
	} else {
		s := strings.TrimSpace(args[1].toString())
		for _, prefix := range []string{">=", "<=", "!=", "==", ">", "<", "="} {
			if strings.HasPrefix(s, prefix) {
				op, other = prefix, strings.TrimSpace(s[len(prefix):])
				break
			}
		}
		if op == "" {
			op, other = "==", s
		}
	}
	cmp := compareVersionStrings(v, other)
	switch op {
	case "==", "=":
		return cmp == 0
	case "!=":
		return cmp != 0
	case ">":
		return cmp > 0
	case "<":
		return cmp < 0
	case ">=":
		return cmp >= 0
	case "<=":
		return cmp <= 0
	}
	return false
}

func compareVersionStrings(a, b string) int {
	seg := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool {
			return !unicode.IsLetter(r) && !unicode.IsDigit(r)
		})
	}
	as, bs := seg(a), seg(b)
	for i := 0; i < len(as) || i < len(bs); i++ {
		var x, y string
		if i < len(as) {
			x = as[i]
		}
		if i < len(bs) {
			y = bs[i]
		}
		xn, xErr := strconv.ParseInt(x, 10, 64)
		yn, yErr := strconv.ParseInt(y, 10, 64)
		if xErr == nil && yErr == nil {
			if xn != yn {
				if xn < yn {
					return -1
				}
				return 1
			}
			continue
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}
