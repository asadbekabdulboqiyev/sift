package remediate

// textrules.go - deterministic structured rules for the configuration and
// dynamic-language files the Go AST cannot see: Nginx, Caddy, Express/Node and
// Python (Django settings, FastAPI/Starlette CORS).
//
// Every rule matches exact line shapes and replaces only the matched lines or
// substrings, so indentation, comments and the rest of the file survive. The
// engine normalises CRLF before matching and restores it afterwards.

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"
)

// lineEdit replaces lines [start,end) (0-based) with lines.
type lineEdit struct {
	start, end int
	lines      []string
	detail     string
}

// textRules is the configuration/dynamic-language rule set.
func textRules() []Rule {
	return []Rule{
		{
			ID: "nginx/tls-protocols", Title: "Nginx: legacy TLS protocols enabled",
			Keywords: []string{"tls", "ssl", "protocol", "cipher", "certificate"},
			Kinds:    []FileKind{KindNginx},
			Apply:    applyTextRule(nginxTLSProtocols),
		},
		{
			ID: "nginx/security-headers", Title: "Nginx: server block without security headers",
			Categories: []Category{CategoryHeaders},
			Keywords:   []string{"header", "csp", "x-frame", "clickjacking"},
			Kinds:      []FileKind{KindNginx},
			Apply:      applyTextRule(nginxSecurityHeaders),
		},
		{
			ID: "caddy/security-headers", Title: "Caddy: site block without security headers",
			Categories: []Category{CategoryHeaders},
			Keywords:   []string{"header", "csp", "x-frame", "clickjacking"},
			Kinds:      []FileKind{KindCaddy},
			Apply:      applyTextRule(caddySecurityHeaders),
		},
		{
			ID: "node/cors-wildcard", Title: "Node: wildcard CORS origin",
			Categories: []Category{CategoryHeaders},
			Keywords:   []string{"cors", "access-control", "origin"},
			Kinds:      []FileKind{KindNode},
			Apply:      applyTextRule(nodeCORSWildcard),
		},
		{
			ID: "node/security-headers", Title: "Express: app without security headers middleware",
			Categories: []Category{CategoryHeaders},
			Keywords:   []string{"header", "helmet", "csp", "x-frame"},
			Kinds:      []FileKind{KindNode},
			Apply:      applyTextRule(nodeSecurityHeaders),
		},
		{
			ID: "python/django-insecure", Title: "Django: insecure cookie/redirect/HSTS settings",
			Keywords: []string{"django", "cookie", "hsts", "secure", "settings"},
			Kinds:    []FileKind{KindPython},
			Apply:    applyTextRule(pythonDjangoInsecure),
		},
		{
			ID: "python/cors-wildcard", Title: "Python: wildcard CORS origin",
			Categories: []Category{CategoryHeaders},
			Keywords:   []string{"cors", "allow_origins", "origin"},
			Kinds:      []FileKind{KindPython},
			Apply:      applyTextRule(pythonCORSWildcard),
		},
		{
			ID: "python/fastapi-headers", Title: "FastAPI: app without security headers middleware",
			Categories: []Category{CategoryHeaders},
			Keywords:   []string{"fastapi", "header", "middleware", "starlette"},
			Kinds:      []FileKind{KindPython},
			Apply:      applyTextRule(pythonFastAPIHeaders),
		},
	}
}

// applyTextRule normalises line endings, collects the edits, applies them
// bottom-up and restores the original endings.
func applyTextRule(match func(path string, lines []string) []lineEdit) func(string, []byte) ([]byte, []Fix, error) {
	return func(path string, src []byte) ([]byte, []Fix, error) {
		crlf := bytes.Contains(src, []byte("\r\n"))
		text := string(src)
		if crlf {
			text = strings.ReplaceAll(text, "\r\n", "\n")
		}
		lines := strings.Split(text, "\n")
		edits := match(path, lines)
		if len(edits) == 0 {
			return src, nil, nil
		}
		// Sort bottom-up and refuse overlaps: a rule must never produce an
		// ambiguous patch.
		for i := 1; i < len(edits); i++ {
			for j := i; j > 0 && edits[j].start > edits[j-1].start; j-- {
				edits[j], edits[j-1] = edits[j-1], edits[j]
			}
		}
		last := len(lines) + 1
		var fixes []Fix
		for _, e := range edits {
			if e.start < 0 || e.end > len(lines) || e.start > e.end || e.end > last {
				return nil, nil, fmt.Errorf("rule produced an invalid or overlapping edit [%d,%d)", e.start, e.end)
			}
			last = e.start
			lines = append(lines[:e.start], append(e.lines, lines[e.end:]...)...)
			fixes = append(fixes, Fix{Path: path, Line: e.start + 1, Detail: e.detail})
		}
		out := strings.Join(lines, "\n")
		if crlf {
			out = strings.ReplaceAll(out, "\n", "\r\n")
		}
		return []byte(out), fixes, nil
	}
}

// indentOf returns the leading whitespace of a line.
func indentOf(line string) string {
	return line[:len(line)-len(strings.TrimLeft(line, " \t"))]
}

// -----------------------------------------------------------------------------
// Nginx
// -----------------------------------------------------------------------------

func nginxTLSProtocols(path string, lines []string) []lineEdit {
	var edits []lineEdit
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "ssl_protocols ") {
			continue
		}
		weak := false
		for _, tok := range strings.Fields(strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(trimmed, "ssl_protocols")), ";")) {
			switch tok {
			case "SSLv2", "SSLv3", "TLSv1", "TLSv1.1":
				weak = true
			}
		}
		if !weak {
			continue
		}
		edits = append(edits, lineEdit{
			start: i, end: i + 1,
			lines:  []string{indentOf(line) + "ssl_protocols TLSv1.2 TLSv1.3;"},
			detail: "ssl_protocols " + strings.TrimSpace(strings.TrimPrefix(trimmed, "ssl_protocols")) + " -> TLSv1.2 TLSv1.3",
		})
	}
	return edits
}

var nginxServerBlock = regexp.MustCompile(`^\s*server\s*\{`)

func nginxSecurityHeaders(path string, lines []string) []lineEdit {
	joined := strings.Join(lines, "\n")
	if strings.Contains(joined, "add_header X-Content-Type-Options") {
		return nil
	}
	for i, line := range lines {
		if !nginxServerBlock.MatchString(line) {
			continue
		}
		ind := indentOf(line) + "    "
		return []lineEdit{{
			start: i + 1, end: i + 1,
			lines: []string{
				ind + "add_header X-Content-Type-Options nosniff always;",
				ind + "add_header X-Frame-Options DENY always;",
				ind + `add_header Content-Security-Policy "default-src 'self'" always;`,
			},
			detail: "server block had no add_header; inserted nosniff, DENY and CSP",
		}}
	}
	return nil
}

// -----------------------------------------------------------------------------
// Caddy
// -----------------------------------------------------------------------------

func caddySecurityHeaders(path string, lines []string) []lineEdit {
	joined := strings.Join(lines, "\n")
	if regexp.MustCompile(`(?m)^\s*header\b`).MatchString(joined) {
		return nil
	}
	for i, line := range lines {
		if !strings.HasSuffix(strings.TrimSpace(line), "{") {
			continue
		}
		ind := indentOf(line) + "\t"
		return []lineEdit{{
			start: i + 1, end: i + 1,
			lines: []string{
				ind + "header {",
				ind + "\tX-Content-Type-Options nosniff",
				ind + "\tX-Frame-Options DENY",
				ind + "\tContent-Security-Policy \"default-src 'self'\"",
				ind + "}",
			},
			detail: "site block had no header directive; inserted nosniff, DENY and CSP",
		}}
	}
	return nil
}

// -----------------------------------------------------------------------------
// Node / Express
// -----------------------------------------------------------------------------

var (
	nodeCORSNoArgs   = regexp.MustCompile(`cors\(\s*\)`)
	nodeCORSStar     = regexp.MustCompile(`origin\s*:\s*(['"])\*(['"])`)
	nodeAllowOrigin  = regexp.MustCompile(`(Access-Control-Allow-Origin['"]\s*,\s*)(['"])\*(['"])`)
	nodeExpressApp   = regexp.MustCompile(`^\s*(?:const|let|var)\s+app\s*=\s*express\(\s*\)`)
	nodeSafeOriginJS = "process.env.ALLOWED_ORIGIN ?? false"
)

func nodeCORSWildcard(path string, lines []string) []lineEdit {
	var edits []lineEdit
	for i, line := range lines {
		switch {
		case nodeCORSNoArgs.MatchString(line):
			edits = append(edits, lineEdit{
				start: i, end: i + 1,
				lines:  []string{nodeCORSNoArgs.ReplaceAllString(line, "cors({ origin: "+nodeSafeOriginJS+" })")},
				detail: "cors() accepted every origin; bound it to ALLOWED_ORIGIN",
			})
		case nodeCORSStar.MatchString(line):
			edits = append(edits, lineEdit{
				start: i, end: i + 1,
				lines:  []string{nodeCORSStar.ReplaceAllString(line, "origin: "+nodeSafeOriginJS)},
				detail: "origin '*' -> ALLOWED_ORIGIN",
			})
		case nodeAllowOrigin.MatchString(line):
			edits = append(edits, lineEdit{
				start: i, end: i + 1,
				lines:  []string{nodeAllowOrigin.ReplaceAllString(line, "${1}process.env.ALLOWED_ORIGIN ?? ''")},
				detail: "Access-Control-Allow-Origin '*' -> ALLOWED_ORIGIN",
			})
		}
	}
	return edits
}

func nodeSecurityHeaders(path string, lines []string) []lineEdit {
	joined := strings.Join(lines, "\n")
	if strings.Contains(joined, "X-Content-Type-Options") || strings.Contains(joined, "helmet(") {
		return nil
	}
	for i, line := range lines {
		if !nodeExpressApp.MatchString(line) {
			continue
		}
		ind := indentOf(line)
		return []lineEdit{{
			start: i + 1, end: i + 1,
			lines: []string{
				ind + "app.use((req, res, next) => {",
				ind + "  res.setHeader('X-Content-Type-Options', 'nosniff');",
				ind + "  res.setHeader('X-Frame-Options', 'DENY');",
				ind + `  res.setHeader('Content-Security-Policy', "default-src 'self'");`,
				ind + "  next();",
				ind + "});",
			},
			detail: "express app had no security headers; inserted a header middleware",
		}}
	}
	return nil
}

// -----------------------------------------------------------------------------
// Python
// -----------------------------------------------------------------------------

var (
	pyAssign = regexp.MustCompile(`^(\s*)([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^#]*?)(\s*#.*)?$`)
	// No backreference: RE2 does not support them, and a mismatched quote pair
	// is not valid Python anyway.
	pyAllowOrigins = regexp.MustCompile(`allow_origins\s*=\s*\[\s*["']\*["']\s*\]`)
	pyFastAPIApp   = regexp.MustCompile(`^\s*app\s*=\s*FastAPI\(`)
)

// pythonDjangoInsecure flips the insecure Django defaults the scanner reports.
func pythonDjangoInsecure(path string, lines []string) []lineEdit {
	want := map[string]string{
		"SECURE_SSL_REDIRECT":         "True",
		"SESSION_COOKIE_SECURE":       "True",
		"CSRF_COOKIE_SECURE":          "True",
		"SECURE_HSTS_SECONDS":         "31536000",
		"SECURE_CONTENT_TYPE_NOSNIFF": "True",
	}
	var edits []lineEdit
	for i, line := range lines {
		m := pyAssign.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		name := m[2]
		target, ok := want[name]
		if !ok {
			continue
		}
		value := strings.TrimSpace(m[3])
		if name == "SECURE_HSTS_SECONDS" {
			if value != "0" {
				continue
			}
		} else if value != "False" {
			continue
		}
		comment := m[4]
		edits = append(edits, lineEdit{
			start: i, end: i + 1,
			lines:  []string{fmt.Sprintf("%s%s = %s%s", m[1], name, target, comment)},
			detail: fmt.Sprintf("%s %s -> %s", name, value, target),
		})
	}
	return edits
}

func pythonCORSWildcard(path string, lines []string) []lineEdit {
	var edits []lineEdit
	for i, line := range lines {
		if !pyAllowOrigins.MatchString(line) {
			continue
		}
		edits = append(edits, lineEdit{
			start: i, end: i + 1,
			lines:  []string{pyAllowOrigins.ReplaceAllString(line, `allow_origins=[o for o in os.environ.get("ALLOWED_ORIGINS", "").split(",") if o]`)},
			detail: `allow_origins ["*"] -> ALLOWED_ORIGINS from the environment`,
		})
	}
	if len(edits) == 0 {
		return nil
	}
	hasImport := false
	for _, line := range lines {
		if strings.TrimSpace(line) == "import os" || strings.HasPrefix(strings.TrimSpace(line), "import os ") {
			hasImport = true
			break
		}
	}
	if !hasImport {
		at := 0
		if len(lines) > 0 && strings.HasPrefix(lines[0], "#!") {
			at = 1
		}
		edits = append(edits, lineEdit{start: at, end: at, lines: []string{"import os"}, detail: "added the missing os import"})
	}
	return edits
}

func pythonFastAPIHeaders(path string, lines []string) []lineEdit {
	joined := strings.Join(lines, "\n")
	if strings.Contains(joined, "X-Content-Type-Options") || strings.Contains(joined, `@app.middleware("http")`) {
		return nil
	}
	for i, line := range lines {
		if !pyFastAPIApp.MatchString(line) {
			continue
		}
		// The assignment may span lines: find the line where the call closes.
		end := i
		depth := strings.Count(line, "(") - strings.Count(line, ")")
		for end < len(lines)-1 && depth > 0 {
			end++
			depth += strings.Count(lines[end], "(") - strings.Count(lines[end], ")")
		}
		ind := indentOf(line)
		return []lineEdit{{
			start: end + 1, end: end + 1,
			lines: []string{
				"",
				ind + `@app.middleware("http")`,
				ind + "async def security_headers(request, call_next):",
				ind + "    response = await call_next(request)",
				ind + `    response.headers["X-Content-Type-Options"] = "nosniff"`,
				ind + `    response.headers["X-Frame-Options"] = "DENY"`,
				ind + `    response.headers["Content-Security-Policy"] = "default-src 'self'"`,
				ind + "    return response",
			},
			detail: "FastAPI app had no security headers; inserted an http middleware",
		}}
	}
	return nil
}
