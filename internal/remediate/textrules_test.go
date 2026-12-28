package remediate

import (
	"strings"
	"testing"
)

// applyText runs one text rule over source.
func applyText(t *testing.T, id string, src string) (string, []Fix) {
	t.Helper()
	for _, r := range textRules() {
		if r.ID != id {
			continue
		}
		out, fixes, err := r.Apply("fixture", []byte(src))
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		return string(out), fixes
	}
	t.Fatalf("rule %s not found", id)
	return "", nil
}

func TestNginxTLSProtocols(t *testing.T) {
	src := "server {\n    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n    ssl_protocols TLSv1.2 TLSv1.3;\n}\n"
	got, fixes := applyText(t, "nginx/tls-protocols", src)
	if strings.Count(got, "ssl_protocols TLSv1.2 TLSv1.3;") != 2 {
		t.Fatalf("weak line not replaced:\n%s", got)
	}
	if len(fixes) != 1 || fixes[0].Line != 2 {
		t.Fatalf("fixes = %v", fixes)
	}
}

func TestNginxSecurityHeaders(t *testing.T) {
	src := "http {\n    server {\n        listen 443 ssl;\n    }\n}\n"
	got, fixes := applyText(t, "nginx/security-headers", src)
	mustContain(t, got,
		"        add_header X-Content-Type-Options nosniff always;",
		"        add_header X-Frame-Options DENY always;",
		`        add_header Content-Security-Policy "default-src 'self'" always;`,
	)
	if len(fixes) != 1 {
		t.Fatalf("fixes = %v", fixes)
	}
	// A config that already sets the header is untouched.
	second, fixes := applyText(t, "nginx/security-headers", got)
	if second != got || len(fixes) != 0 {
		t.Fatalf("not idempotent:\n%s", second)
	}
}

func TestCaddySecurityHeaders(t *testing.T) {
	src := "example.com {\n\treverse_proxy localhost:8080\n}\n"
	got, fixes := applyText(t, "caddy/security-headers", src)
	mustContain(t, got,
		"\theader {",
		"\t\tX-Content-Type-Options nosniff",
		"\t\tContent-Security-Policy \"default-src 'self'\"",
	)
	if len(fixes) != 1 {
		t.Fatalf("fixes = %v", fixes)
	}
	if again, _ := applyText(t, "caddy/security-headers", got); again != got {
		t.Fatalf("not idempotent:\n%s", again)
	}
}

func TestNodeCORSWildcard(t *testing.T) {
	src := "const app = express();\napp.use(cors());\napp.use(cors({ origin: '*' }));\nres.setHeader('Access-Control-Allow-Origin', '*');\n"
	got, fixes := applyText(t, "node/cors-wildcard", src)
	mustContain(t, got,
		"app.use(cors({ origin: process.env.ALLOWED_ORIGIN ?? false }));",
		"app.use(cors({ origin: process.env.ALLOWED_ORIGIN ?? false }));",
		"res.setHeader('Access-Control-Allow-Origin', process.env.ALLOWED_ORIGIN ?? '');",
	)
	if strings.Contains(got, "'*'") {
		t.Fatalf("wildcard survived:\n%s", got)
	}
	if len(fixes) != 3 {
		t.Fatalf("fixes = %d, want 3", len(fixes))
	}
}

func TestNodeSecurityHeaders(t *testing.T) {
	src := "const express = require('express');\nconst app = express();\napp.get('/', (req, res) => res.send('ok'));\n"
	got, fixes := applyText(t, "node/security-headers", src)
	mustContain(t, got,
		"app.use((req, res, next) => {",
		"res.setHeader('X-Content-Type-Options', 'nosniff');",
		`res.setHeader('Content-Security-Policy', "default-src 'self'");`,
	)
	if len(fixes) != 1 {
		t.Fatalf("fixes = %v", fixes)
	}
	if again, _ := applyText(t, "node/security-headers", got); again != got {
		t.Fatalf("not idempotent:\n%s", again)
	}
	// Helmet is already a header solution: stay out of its way.
	if out, _ := applyText(t, "node/security-headers", "const app = express();\napp.use(helmet());\n"); strings.Contains(out, "X-Frame-Options") {
		t.Fatalf("helmet app was patched:\n%s", out)
	}
}

func TestPythonDjangoInsecure(t *testing.T) {
	src := "SECURE_SSL_REDIRECT = False\nSESSION_COOKIE_SECURE = False  # keep sessions on https\nCSRF_COOKIE_SECURE = False\nSECURE_HSTS_SECONDS = 0\nDEBUG = False\nSESSION_COOKIE_SECURE = True\n"
	got, fixes := applyText(t, "python/django-insecure", src)
	mustContain(t, got,
		"SECURE_SSL_REDIRECT = True",
		"SESSION_COOKIE_SECURE = True  # keep sessions on https",
		"CSRF_COOKIE_SECURE = True",
		"SECURE_HSTS_SECONDS = 31536000",
		"DEBUG = False",
	)
	if strings.Count(got, "SESSION_COOKIE_SECURE = True") != 2 {
		t.Fatalf("already-secure line changed:\n%s", got)
	}
	if len(fixes) != 4 {
		t.Fatalf("fixes = %d, want 4", len(fixes))
	}
}

func TestPythonCORSWildcard(t *testing.T) {
	src := "from fastapi import FastAPI\nfrom fastapi.middleware.cors import CORSMiddleware\n\napp = FastAPI()\napp.add_middleware(CORSMiddleware, allow_origins=[\"*\"])\n"
	got, fixes := applyText(t, "python/cors-wildcard", src)
	mustContain(t, got,
		"import os\n",
		`allow_origins=[o for o in os.environ.get("ALLOWED_ORIGINS", "").split(",") if o]`,
	)
	if strings.Contains(got, `["*"]`) {
		t.Fatalf("wildcard survived:\n%s", got)
	}
	if len(fixes) != 2 {
		t.Fatalf("fixes = %d, want 2 (origin + import)", len(fixes))
	}
	// With the import already present, only the origin line changes.
	again, fixes := applyText(t, "python/cors-wildcard", got)
	if again != got || len(fixes) != 0 {
		t.Fatalf("not idempotent:\n%s", again)
	}
}

func TestPythonFastAPIHeaders(t *testing.T) {
	src := "from fastapi import FastAPI\n\napp = FastAPI(\n    title=\"Bank API\",\n)\n\n@app.get(\"/\")\ndef root():\n    return {}\n"
	got, fixes := applyText(t, "python/fastapi-headers", src)
	mustContain(t, got,
		`@app.middleware("http")`,
		"async def security_headers(request, call_next):",
		`response.headers["X-Content-Type-Options"] = "nosniff"`,
	)
	// Inserted after the closing paren of the multi-line constructor.
	if strings.Index(got, "@app.middleware") < strings.Index(got, "    title=\"Bank API\",\n)") {
		t.Fatalf("middleware inserted inside the constructor:\n%s", got)
	}
	if len(fixes) != 1 {
		t.Fatalf("fixes = %v", fixes)
	}
	if again, _ := applyText(t, "python/fastapi-headers", got); again != got {
		t.Fatalf("not idempotent:\n%s", again)
	}
}

func TestTextRulesPreserveCRLF(t *testing.T) {
	src := "app = FastAPI()\r\n"
	got, _ := applyText(t, "python/fastapi-headers", src)
	if !strings.Contains(got, "\r\n") || strings.Contains(strings.ReplaceAll(got, "\r\n", ""), "\n") {
		t.Fatalf("CRLF was not preserved:\n%q", got)
	}
}
