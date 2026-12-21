package remediate

// goast.go - Go rules on the real syntax tree.
//
// Every rule parses the file with go/parser, rewrites the AST, and lets
// go/format print it again: the patch cannot corrupt surrounding formatting
// because the formatter owns it. A rule only fires on an exact, recognisable
// shape (a database call whose SQL argument is concatenated, a tls.Config
// literal with a weak minimum, a map write in an unlocked method, a handler
// that never sets a header), so the result is deterministic and reviewable.

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
)

// goRules is the Go rule set.
func goRules() []Rule {
	return []Rule{
		{
			ID:         "go/sql-concat",
			Title:      "SQL string concatenation -> parameterized query",
			Categories: []Category{CategoryInjection},
			Keywords:   []string{"sql", "sqli", "sql injection", "query", "injection"},
			Kinds:      []FileKind{KindGo},
			Apply:      applyGo(ruleSQLConcat),
		},
		{
			ID:         "go/tls-min-version",
			Title:      "Weak TLS configuration -> TLS 1.2 minimum, verification on",
			Categories: []Category{CategoryHeaders},
			Keywords:   []string{"tls", "ssl", "cipher", "certificate", "transport"},
			Kinds:      []FileKind{KindGo},
			Apply:      applyGo(ruleTLSConfig),
		},
		{
			ID:         "go/mutex-guard",
			Title:      "Shared map written without its mutex",
			Categories: []Category{CategoryRace},
			Keywords:   []string{"race", "mutex", "concurrent", "lock", "idempotency"},
			Kinds:      []FileKind{KindGo},
			Apply:      applyGo(ruleMutexGuard),
		},
		{
			ID:         "go/security-headers",
			Title:      "Handler without security headers",
			Categories: []Category{CategoryHeaders},
			Keywords:   []string{"header", "csp", "cors", "x-frame", "clickjacking"},
			Kinds:      []FileKind{KindGo},
			Apply:      applyGo(ruleSecurityHeaders),
		},
	}
}

// goRewrite is the AST half of a Go rule.
type goRewrite func(path string, fset *token.FileSet, file *ast.File) (fixes []Fix)

// applyGo wraps a rewrite into a Rule.Apply: parse, rewrite, format.
func applyGo(rewrite goRewrite) func(path string, src []byte) ([]byte, []Fix, error) {
	return func(path string, src []byte) ([]byte, []Fix, error) {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, src, parser.ParseComments)
		if err != nil {
			return nil, nil, fmt.Errorf("parse: %w", err)
		}
		fixes := rewrite(path, fset, file)
		if len(fixes) == 0 {
			return src, nil, nil
		}
		var buf bytes.Buffer
		if err := format.Node(&buf, fset, file); err != nil {
			return nil, nil, fmt.Errorf("format: %w", err)
		}
		out, err := format.Source(buf.Bytes())
		if err != nil {
			return nil, nil, fmt.Errorf("gofmt: %w", err)
		}
		return out, fixes, nil
	}
}

func newFix(path string, fset *token.FileSet, ruleID, title string, pos token.Pos, detail string) Fix {
	return Fix{RuleID: ruleID, Title: title, Path: path, Line: fset.Position(pos).Line, Detail: detail}
}

// -----------------------------------------------------------------------------
// SQL concatenation -> parameterized query
// -----------------------------------------------------------------------------

var sqlMethods = map[string]int{
	"Query": 0, "QueryRow": 0, "Exec": 0,
	"QueryContext": 1, "QueryRowContext": 1, "ExecContext": 1,
}

func ruleSQLConcat(path string, fset *token.FileSet, file *ast.File) []Fix {
	var fixes []Fix
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		idx, ok := sqlMethods[sel.Sel.Name]
		if !ok || len(call.Args) <= idx {
			return true
		}
		query, params, detail := parameterize(call.Args[idx])
		if query == nil {
			return true
		}
		// Replace the SQL argument and insert the captured values after it.
		rest := append([]ast.Expr{}, call.Args[idx+1:]...)
		call.Args = append(call.Args[:idx], query)
		call.Args = append(call.Args, params...)
		call.Args = append(call.Args, rest...)
		fixes = append(fixes, newFix(path, fset, "go/sql-concat",
			"SQL string concatenation -> parameterized query", call.Pos(), detail))
		return true
	})
	return fixes
}

// parameterize turns a concatenated or Sprintf-built SQL argument into a
// literal with placeholders plus the values to pass as arguments. It returns
// nil for anything it cannot rewrite exactly.
func parameterize(arg ast.Expr) (query ast.Expr, params []ast.Expr, detail string) {
	switch e := arg.(type) {
	case *ast.BinaryExpr:
		parts := flattenConcat(e)
		if len(parts) < 2 {
			return nil, nil, ""
		}
		var sb strings.Builder
		literals := 0
		for _, p := range parts {
			if lit, ok := p.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				v, err := strconv.Unquote(lit.Value)
				if err != nil {
					return nil, nil, ""
				}
				sb.WriteString(v)
				literals++
				continue
			}
			sb.WriteString("?")
			params = append(params, p)
		}
		if literals == 0 || len(params) == 0 {
			return nil, nil, ""
		}
		return stringLit(sb.String()), params,
			fmt.Sprintf("%d concatenated value(s) parameterized", len(params))
	case *ast.CallExpr:
		sel, ok := e.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Sprintf" {
			return nil, nil, ""
		}
		if id, ok := sel.X.(*ast.Ident); !ok || id.Name != "fmt" {
			return nil, nil, ""
		}
		if len(e.Args) < 2 {
			return nil, nil, ""
		}
		lit, ok := e.Args[0].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return nil, nil, ""
		}
		format, err := strconv.Unquote(lit.Value)
		if err != nil {
			return nil, nil, ""
		}
		rewritten, verbs, ok := placeholderFormat(format)
		if !ok || verbs != len(e.Args)-1 {
			return nil, nil, ""
		}
		return stringLit(rewritten), e.Args[1:],
			fmt.Sprintf("fmt.Sprintf with %d verb(s) parameterized", verbs)
	}
	return nil, nil, ""
}

// flattenConcat flattens a left-associative + chain into its operands.
func flattenConcat(e ast.Expr) []ast.Expr {
	if b, ok := e.(*ast.BinaryExpr); ok && b.Op == token.ADD {
		return append(flattenConcat(b.X), flattenConcat(b.Y)...)
	}
	return []ast.Expr{e}
}

// placeholderFormat replaces every formatting verb with a SQL placeholder.
// It refuses anything it cannot count exactly ('*' width, a trailing '%',
// a non-letter verb), so a wrong rewrite is never produced.
func placeholderFormat(format string) (out string, verbs int, ok bool) {
	var sb strings.Builder
	for i := 0; i < len(format); i++ {
		c := format[i]
		if c != '%' {
			sb.WriteByte(c)
			continue
		}
		if i+1 < len(format) && format[i+1] == '%' {
			sb.WriteByte('%') // Sprintf renders %% as a literal %
			i++
			continue
		}
		j := i + 1
		for j < len(format) && strings.ContainsRune("+- #0123456789.", rune(format[j])) {
			if format[j] == '*' {
				return "", 0, false
			}
			j++
		}
		if j >= len(format) || !isLetter(format[j]) {
			return "", 0, false
		}
		sb.WriteByte('?')
		verbs++
		i = j
	}
	return sb.String(), verbs, true
}

func isLetter(b byte) bool { return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') }

func stringLit(v string) *ast.BasicLit {
	return &ast.BasicLit{Kind: token.STRING, Value: strconv.Quote(v)}
}

// -----------------------------------------------------------------------------
// Weak TLS configuration
// -----------------------------------------------------------------------------

var weakTLSVersions = map[string]bool{
	"VersionSSL30": true, "VersionTLS10": true, "VersionTLS11": true,
}

func ruleTLSConfig(path string, fset *token.FileSet, file *ast.File) []Fix {
	var fixes []Fix
	ast.Inspect(file, func(n ast.Node) bool {
		cl, ok := n.(*ast.CompositeLit)
		if !ok || !isTLSConfig(cl.Type) {
			return true
		}
		var minVersion *ast.KeyValueExpr
		for _, elt := range cl.Elts {
			kv, ok := elt.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			key, ok := kv.Key.(*ast.Ident)
			if !ok {
				continue
			}
			switch key.Name {
			case "MinVersion":
				minVersion = kv
				if weakTLSValue(kv.Value) {
					old := exprString(kv.Value)
					kv.Value = &ast.SelectorExpr{X: ast.NewIdent("tls"), Sel: ast.NewIdent("VersionTLS12")}
					fixes = append(fixes, newFix(path, fset, "go/tls-min-version",
						"Weak TLS configuration -> TLS 1.2 minimum, verification on", kv.Pos(),
						fmt.Sprintf("MinVersion %s raised to tls.VersionTLS12", old)))
				}
			case "InsecureSkipVerify":
				if id, ok := kv.Value.(*ast.Ident); ok && id.Name == "true" {
					kv.Value = ast.NewIdent("false")
					fixes = append(fixes, newFix(path, fset, "go/tls-min-version",
						"Weak TLS configuration -> TLS 1.2 minimum, verification on", kv.Pos(),
						"InsecureSkipVerify true -> false"))
				}
			}
		}
		if minVersion == nil {
			cl.Elts = append(cl.Elts, &ast.KeyValueExpr{
				Key:   ast.NewIdent("MinVersion"),
				Value: &ast.SelectorExpr{X: ast.NewIdent("tls"), Sel: ast.NewIdent("VersionTLS12")},
			})
			fixes = append(fixes, newFix(path, fset, "go/tls-min-version",
				"Weak TLS configuration -> TLS 1.2 minimum, verification on", cl.Pos(),
				"MinVersion was unset (Go's default accepts TLS 1.0); set tls.VersionTLS12"))
		}
		return true
	})
	return fixes
}

func isTLSConfig(t ast.Expr) bool {
	sel, ok := t.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == "tls" && sel.Sel.Name == "Config"
}

// weakTLSValue reports whether a MinVersion value is below TLS 1.2: an old
// tls.Version* constant or the zero literal (which means the Go default).
func weakTLSValue(e ast.Expr) bool {
	switch v := e.(type) {
	case *ast.SelectorExpr:
		return weakTLSVersions[v.Sel.Name]
	case *ast.BasicLit:
		return v.Value == "0"
	}
	return false
}

// exprString renders an expression for a fix detail (best effort).
func exprString(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.SelectorExpr:
		return exprString(v.X) + "." + v.Sel.Name
	case *ast.Ident:
		return v.Name
	case *ast.BasicLit:
		return v.Value
	}
	return "expression"
}

// -----------------------------------------------------------------------------
// Shared map written without its mutex
// -----------------------------------------------------------------------------

func ruleMutexGuard(path string, fset *token.FileSet, file *ast.File) []Fix {
	local := localStructs(file)
	var fixes []Fix
	for _, decl := range file.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Recv == nil || fd.Body == nil || len(fd.Recv.List) == 0 {
			continue
		}
		recvName, typeName, ok := receiver(fd.Recv.List[0])
		if !ok || recvName == "_" {
			continue
		}
		st, ok := local[typeName]
		if !ok {
			continue
		}
		muField, mapFields := structGuards(st)
		if muField == "" || len(mapFields) == 0 {
			continue
		}
		if hasLockCall(fd.Body, recvName, muField) {
			continue
		}
		written := writtenMapField(fd.Body, recvName, mapFields)
		if written == "" {
			continue
		}
		lock := &ast.ExprStmt{X: &ast.CallExpr{
			Fun: &ast.SelectorExpr{
				X:   &ast.SelectorExpr{X: ast.NewIdent(recvName), Sel: ast.NewIdent(muField)},
				Sel: ast.NewIdent("Lock"),
			},
		}}
		unlock := &ast.DeferStmt{Call: &ast.CallExpr{
			Fun: &ast.SelectorExpr{
				X:   &ast.SelectorExpr{X: ast.NewIdent(recvName), Sel: ast.NewIdent(muField)},
				Sel: ast.NewIdent("Unlock"),
			},
		}}
		fd.Body.List = append([]ast.Stmt{lock, unlock}, fd.Body.List...)
		fixes = append(fixes, newFix(path, fset, "go/mutex-guard",
			"Shared map written without its mutex", fd.Pos(),
			fmt.Sprintf("%s.%s written in %s without %s.%s held; inserted Lock/defer Unlock", recvName, written, fd.Name.Name, recvName, muField)))
	}
	return fixes
}

// localStructs indexes the struct type declarations of one file.
func localStructs(file *ast.File) map[string]*ast.StructType {
	out := map[string]*ast.StructType{}
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.TYPE {
			continue
		}
		for _, spec := range gd.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok {
				continue
			}
			if st, ok := ts.Type.(*ast.StructType); ok {
				out[ts.Name.Name] = st
			}
		}
	}
	return out
}

// receiver returns the receiver name and its base type name.
func receiver(field *ast.Field) (name, typeName string, ok bool) {
	if len(field.Names) == 0 {
		return "", "", false
	}
	name = field.Names[0].Name
	t := field.Type
	if star, ok := t.(*ast.StarExpr); ok {
		t = star.X
	}
	id, ok := t.(*ast.Ident)
	if !ok {
		return "", "", false
	}
	return name, id.Name, true
}

// structGuards finds the mutex field and the map fields of a struct.
func structGuards(st *ast.StructType) (mu string, maps []string) {
	for _, field := range st.Fields.List {
		switch t := field.Type.(type) {
		case *ast.SelectorExpr:
			if id, ok := t.X.(*ast.Ident); ok && id.Name == "sync" &&
				(t.Sel.Name == "Mutex" || t.Sel.Name == "RWMutex") && len(field.Names) > 0 {
				mu = field.Names[0].Name
			}
		case *ast.MapType:
			for _, n := range field.Names {
				maps = append(maps, n.Name)
			}
		}
	}
	return mu, maps
}

// hasLockCall reports whether the body already takes this mutex (in any
// form); if so the rule stays out of the way rather than guessing about
// partial locking.
func hasLockCall(body *ast.BlockStmt, recv, mu string) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if sel.Sel.Name != "Lock" && sel.Sel.Name != "RLock" {
			return true
		}
		inner, ok := sel.X.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		id, ok := inner.X.(*ast.Ident)
		if ok && id.Name == recv && inner.Sel.Name == mu {
			found = true
			return false
		}
		return true
	})
	return found
}

// writtenMapField returns the first map field assigned through the receiver.
func writtenMapField(body *ast.BlockStmt, recv string, maps []string) string {
	fields := map[string]bool{}
	for _, m := range maps {
		fields[m] = true
	}
	found := ""
	ast.Inspect(body, func(n ast.Node) bool {
		if found != "" {
			return false
		}
		as, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for _, lhs := range as.Lhs {
			idx, ok := lhs.(*ast.IndexExpr)
			if !ok {
				continue
			}
			sel, ok := idx.X.(*ast.SelectorExpr)
			if !ok {
				continue
			}
			id, ok := sel.X.(*ast.Ident)
			if ok && id.Name == recv && fields[sel.Sel.Name] {
				found = sel.Sel.Name
				return false
			}
		}
		return true
	})
	return found
}

// -----------------------------------------------------------------------------
// Handler without security headers
// -----------------------------------------------------------------------------

func ruleSecurityHeaders(path string, fset *token.FileSet, file *ast.File) []Fix {
	var fixes []Fix
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "HandleFunc" || len(call.Args) < 2 {
			return true
		}
		lit, ok := call.Args[1].(*ast.FuncLit)
		if !ok || lit.Body == nil || lit.Type.Params == nil || len(lit.Type.Params.List) == 0 {
			return true
		}
		first := lit.Type.Params.List[0]
		if len(first.Names) == 0 || !isResponseWriter(first.Type) {
			return true
		}
		w := first.Names[0].Name
		if w == "_" || hasHeaderCall(lit.Body, w) {
			return true
		}
		headers := [][2]string{
			{"X-Content-Type-Options", "nosniff"},
			{"X-Frame-Options", "DENY"},
			{"Content-Security-Policy", "default-src 'self'"},
		}
		stmts := make([]ast.Stmt, 0, len(headers))
		for _, h := range headers {
			stmts = append(stmts, headerSetStmt(w, h[0], h[1]))
		}
		lit.Body.List = append(stmts, lit.Body.List...)
		fixes = append(fixes, newFix(path, fset, "go/security-headers",
			"Handler without security headers", lit.Pos(),
			fmt.Sprintf("added %d security headers to the HandleFunc handler", len(headers))))
		return true
	})
	return fixes
}

func isResponseWriter(t ast.Expr) bool {
	switch v := t.(type) {
	case *ast.SelectorExpr:
		return v.Sel.Name == "ResponseWriter"
	case *ast.Ident:
		return v.Name == "ResponseWriter"
	}
	return false
}

func hasHeaderCall(body *ast.BlockStmt, w string) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Header" {
			return true
		}
		if id, ok := sel.X.(*ast.Ident); ok && id.Name == w {
			found = true
			return false
		}
		return true
	})
	return found
}

// headerSetStmt builds `w.Header().Set(key, value)`.
func headerSetStmt(w, key, value string) ast.Stmt {
	return &ast.ExprStmt{X: &ast.CallExpr{
		Fun: &ast.SelectorExpr{
			X: &ast.CallExpr{Fun: &ast.SelectorExpr{
				X:   ast.NewIdent(w),
				Sel: ast.NewIdent("Header"),
			}},
			Sel: ast.NewIdent("Set"),
		},
		Args: []ast.Expr{stringLit(key), stringLit(value)},
	}}
}
