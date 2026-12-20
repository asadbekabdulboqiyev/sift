package remediate

func playbookInjection() Playbook {
	return Playbook{
		Category: CategoryInjection,
		Title:    "Injection (SQLi / SSTI / XXE / Path Traversal)",
		Summary:  "use parameterized queries and allow-lists, disable template evaluation on untrusted input, harden XML parsers against DTD/XXE, and virtual-patch known injection signatures at the edge",
		Virtual: []Artifact{
			{Lang: LangShield, Title: "Sift Shield policy: block SQLi/SSTI/XXE signatures", Code: `# shield.policy.yaml
mode: inline
upstream: ${UPSTREAM_URL}
policies:
  - name: sqli-block
    match: { path_prefix: "/" }
    deny_when:
      - body_regex: "(?i)(union\\s+select|or\\s+1=1|information_schema|sleep\\s*\\(|;\\s*(drop|delete|update|insert)\\s+)"
      - query_regex: "(?i)(union\\s+select|or\\s+1=1|information_schema|--\\s)"
    action: block
    status: 403
  - name: ssti-block
    match: { path_prefix: "/" }
    deny_when:
      - body_regex: "(\\{\\{.*\\}\\}|\\$\\{.*\\}|<%.*%>|#\\{.*\\})"
    action: block
    status: 403
  - name: xxe-block
    match: { headers: { Content-Type: "(?i)(xml|soap)" } }
    deny_when:
      - body_regex: "(?is)<!\\s*doctype\\b|<!\\s*entity\\b|\\bSYSTEM\\b"
    action: block
    status: 400
  - name: path-traversal-block
    match: { path_prefix: "/" }
    deny_when:
      - path_regex: "(\\.\\./|%2e%2e%2f|%2e%2e/)"
    action: block
    status: 400
ban:
  enabled: true
  ttl: 15m
  capacity: 1024`},
			{Lang: LangNginx, Title: "Nginx: reject common injection and traversal payloads", Code: `# Basic edge WAF rules (defense in depth; app must still validate).
location / {
    # Path traversal
    if ($uri ~* "(\\.\\.|%2e%2e)") { return 400; }
    # SQLi signatures in query string
    if ($query_string ~* "(union%20select|information_schema|or%201=1|sleep%28)") { return 403; }
    # Block DTD/ENTITY in XML uploads
    if ($http_content_type ~* "(xml|soap)") {
        # Requires client_body_in_file_only or lua for body inspection; enforce size cap.
        client_max_body_size 256k;
    }
    proxy_pass https://api_upstream;
    proxy_set_header Host $host;
    proxy_set_header X-Request-Id $request_id;
}`},
			{Lang: LangEnvoy, Title: "Envoy: RBAC/header/body-size guards for injection surfaces", Code: `http_filters:
- name: envoy.filters.http.rbac
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC
    rules:
      action: DENY
      policies:
        xxe-doctype:
          permissions: [{ any: true }]
          principals:
          - header:
              name: content-type
              string_match: { safe_regex: { regex: "(?i).*(xml|soap).*" } }
        traversal:
          permissions:
          - url_path:
              path: { safe_regex: { regex: ".*(\\.\\./|%2e%2e%2f).*" } }
          principals: [{ any: true }]
- name: envoy.filters.http.buffer
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.buffer.v3.Buffer
    max_request_bytes: 262144
- name: envoy.filters.http.router
  typed_config: { "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router }`},
		},
		Code: []Artifact{
			{Lang: LangGo, Title: "Go: parameterized SQL, no template eval on input, safe XML", Code: `package store

import (
	"context"
	"database/sql"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"regexp"
)

var idRe = regexp.MustCompile(` + "`" + `^[A-Za-z0-9._:-]{1,64}$` + "`" + `)

func GetUser(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	id := r.PathValue("id")
	if !idRe.MatchString(id) { http.Error(w, "bad request", 400); return }
	// Parameterized query: never concatenate user input into SQL.
	const q = "SELECT id, email FROM users WHERE id = $1"
	var uid, email string
	err := db.QueryRowContext(r.Context(), q, id).Scan(&uid, &email)
	if errors.Is(err, sql.ErrNoRows) { http.Error(w, "not found", 404); return }
	if err != nil { http.Error(w, "internal error", 500); return }
	_, _ = uid; _ = email
}

func ParseXML(ctx context.Context, r io.Reader, v any) error {
	// Hardened decoder: no DTD/entities resolved by Go's encoding/xml; still bound size.
	dec := xml.NewDecoder(io.LimitReader(r, 256*1024))
	dec.Strict = true
	return dec.Decode(v)
}`},
			{Lang: LangJava, Title: "Java: PreparedStatement + hardened XML parser", Code: `public User findUser(String id) {
    if (id == null || !id.matches("^[A-Za-z0-9._:-]{1,64}$")) {
        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid id");
    }
    // Parameterized query prevents SQL injection.
    return jdbc.queryForObject("SELECT id, email FROM users WHERE id = ?",
        (rs, n) -> new User(rs.getString("id"), rs.getString("email")), id);
}

public Document parseXmlSafely(InputStream in) throws Exception {
    DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
    dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
    dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
    dbf.setXIncludeAware(false);
    dbf.setExpandEntityReferences(false);
    return dbf.newDocumentBuilder().parse(in);
}`},
			{Lang: LangNode, Title: "Node.js: parameterized query + no SSTI on user input", Code: `import { Pool } from "pg";

const pool = new Pool({ connectionString: process.env.DATABASE_URL });

app.get("/users/:id", async (req, res) => {
  const id = String(req.params.id || "");
  if (!/^[A-Za-z0-9._:-]{1,64}$/.test(id)) return res.status(400).json({ error: "invalid_id" });
  // Parameterized query: never interpolate user input.
  const { rows } = await pool.query("SELECT id, email FROM users WHERE id = $1", [id]);
  if (rows.length === 0) return res.status(404).json({ error: "not_found" });
  return res.json({ id: rows[0].id, email: rows[0].email });
});

// Never render user-controlled templates:
// BAD: ejs.render(userInput) / handlebars.compile(userInput)
// GOOD: render a fixed template with escaped data only.
app.set("view options", { escape: (s) => String(s).replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])) });`},
			{Lang: LangPython, Title: "Python (FastAPI): parameterized SQLAlchemy + safe XML", Code: `from defusedxml.ElementTree import fromstring as safe_fromstring
from fastapi import FastAPI, HTTPException, Path
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

app = FastAPI()

@app.get("/users/{user_id}")
async def get_user(
    user_id: str = Path(..., min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._:-]+$"),
    db: AsyncSession = Depends(),
):
    # Parameterized query - never f-string SQL with user input.
    row = (await db.execute(text("SELECT id, email FROM users WHERE id=:id"), {"id": user_id})).mappings().first()
    if row is None:
        raise HTTPException(status_code=404, detail="not_found")
    return {"id": row["id"], "email": row["email"]}

def parse_xml_safely(xml_bytes: bytes):
    # defusedxml rejects DTD/entities (XXE).
    if len(xml_bytes) > 256 * 1024:
        raise ValueError("xml too large")
    return safe_fromstring(xml_bytes)`},
		},
	}
}

func playbookSOAP() Playbook {
	return Playbook{
		Category: CategorySOAP,
		Title:    "SOAP / WSDL XXE and XML Injection",
		Summary:  "disable DTD/external entities in XML parsers, reject DOCTYPE at the gateway, enforce SOAP schema/size limits, and require authenticated, authorized operations",
		Virtual: []Artifact{
			{Lang: LangShield, Title: "Sift Shield policy: block DOCTYPE/ENTITY in SOAP/XML", Code: `# shield.policy.yaml
mode: inline
upstream: ${UPSTREAM_URL}
policies:
  - name: soap-xxe-block
    match:
      path_regex: "^/(soap|wsdl|service|.*\\.wsdl).*$"
      methods: [POST]
    deny_when:
      - body_regex: "(?is)<!\\s*doctype\\b|<!\\s*entity\\b|SYSTEM\\s+[\"']|PUBLIC\\s+[\"']"
    action: block
    status: 400
  - name: soap-size-limit
    match: { path_regex: "^/(soap|wsdl|service).*$" }
    limits: { max_body_bytes: 262144 }
    action: block
    status: 413
  - name: soap-auth
    match: { path_regex: "^/(soap|service).*$", methods: [POST] }
    require:
      - header: Authorization
        pattern: "^Bearer [A-Za-z0-9._-]+$"
    action: block
    status: 401`},
			{Lang: LangNginx, Title: "Nginx: SOAP endpoint size/auth guard and content-type gate", Code: `location ~ ^/(soap|wsdl|service) {
    if ($request_method = POST) {
        if ($http_content_type !~* "xml|soap") { return 415; }
        if ($http_authorization = "") { return 401; }
    }
    client_max_body_size 256k;
    proxy_pass https://api_upstream;
    proxy_set_header Host $host;
    proxy_read_timeout 10s;
    proxy_send_timeout 10s;
    # Hide internal WSDL if not needed publicly.
    # location ~ \.wsdl$ { allow 10.0.0.0/8; deny all; }
}`},
			{Lang: LangEnvoy, Title: "Envoy: route limits for SOAP services", Code: `routes:
- match: { safe_regex: { regex: "^/(soap|wsdl|service).*" } }
  route: { cluster: app, timeout: 10s }
  typed_per_filter_config:
    envoy.filters.http.buffer:
      "@type": type.googleapis.com/envoy.extensions.filters.http.buffer.v3.BufferPerRoute
      buffer: { max_request_bytes: 262144 }
http_filters:
- name: envoy.filters.http.local_ratelimit
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
    stat_prefix: soap
    token_bucket: { max_tokens: 30, tokens_per_fill: 30, fill_interval: 60s }
    filter_enabled: { default_value: { numerator: 100 } }
    filter_enforced: { default_value: { numerator: 100 } }
- name: envoy.filters.http.router
  typed_config: { "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router }`},
		},
		Code: []Artifact{
			{Lang: LangGo, Title: "Go: reject DOCTYPE and parse XML with strict decoder", Code: `package soap

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
)

func Handler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost { http.Error(w, "method not allowed", 405); return }
	body, err := io.ReadAll(io.LimitReader(r.Body, 256*1024))
	if err != nil { http.Error(w, "bad request", 400); return }
	lower := bytes.ToLower(body)
	if bytes.Contains(lower, []byte("<!doctype")) || bytes.Contains(lower, []byte("<!entity")) {
		http.Error(w, "invalid xml", 400); return
	}
	dec := xml.NewDecoder(bytes.NewReader(body))
	dec.Strict = true
	// Decode into a concrete struct, not arbitrary tokens.
	var env struct {
		XMLName xml.Name ` + "`xml:\"Envelope\"`" + `
		Body    struct{ Inner []byte ` + "`xml:\",innerxml\"`" + ` } ` + "`xml:\"Body\"`" + `
	}
	if err := dec.Decode(&env); err != nil && !errors.Is(err, io.EOF) {
		http.Error(w, "invalid xml", 400); return
	}
	w.Header().Set("Content-Type", "application/soap+xml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
}`},
			{Lang: LangJava, Title: "Java: hardened JAXP/SOAP parser", Code: `@Bean
public ServletRegistrationBean<MessageDispatcherServlet> soapServlet(ApplicationContext ctx) {
    MessageDispatcherServlet servlet = new MessageDispatcherServlet();
    servlet.setApplicationContext(ctx);
    servlet.setTransformWsdlLocations(true);
    return new ServletRegistrationBean<>(servlet, "/soap/*");
}

public SOAPMessage parseSoapSafely(InputStream in) throws Exception {
    // Hardened XML input factory prevents XXE.
    XMLInputFactory xif = XMLInputFactory.newFactory();
    xif.setProperty(XMLInputFactory.SUPPORT_DTD, false);
    xif.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);
    xif.setProperty("javax.xml.stream.isSupportingExternalEntities", false);
    MessageFactory mf = MessageFactory.newInstance(SOAPConstants.SOAP_1_2_PROTOCOL);
    return mf.createMessage(new MimeHeaders(), in);
}`},
			{Lang: LangNode, Title: "Node.js: reject DTD and parse SOAP with strict limits", Code: `import { XMLParser } from "fast-xml-parser";

const parser = new XMLParser({
  ignoreAttributes: false,
  allowBooleanAttributes: false,
  processEntities: false, // do not expand entities
  // reject DOCTYPE by pre-scan below
});

app.post("/soap", express.text({ type: ["application/soap+xml", "text/xml", "application/xml"], limit: "256kb" }), (req, res) => {
  const body = String(req.body || "");
  if (/<!\s*doctype\b|<!\s*entity\b/i.test(body)) {
    return res.status(400).json({ error: "invalid_xml" });
  }
  let doc;
  try { doc = parser.parse(body); } catch { return res.status(400).json({ error: "invalid_xml" }); }
  // Validate expected SOAP envelope structure before acting.
  if (!doc?.["soap:Envelope"] && !doc?.["soapenv:Envelope"] && !doc?.Envelope) {
    return res.status(400).json({ error: "invalid_soap" });
  }
  return res.type("application/soap+xml").status(200).send("<ok/>");
});`},
			{Lang: LangPython, Title: "Python (FastAPI): defusedxml SOAP parsing", Code: `from defusedxml import ElementTree as ET
from fastapi import FastAPI, Header, HTTPException, Request

app = FastAPI()

@app.post("/soap")
async def soap_endpoint(request: Request, content_type: str = Header(default="")):
    if "xml" not in content_type.lower() and "soap" not in content_type.lower():
        raise HTTPException(status_code=415, detail="unsupported_media_type")
    body = await request.body()
    if len(body) > 256 * 1024:
        raise HTTPException(status_code=413, detail="too_large")
    lowered = body.lower()
    if b"<!doctype" in lowered or b"<!entity" in lowered:
        raise HTTPException(status_code=400, detail="invalid_xml")
    try:
        root = ET.fromstring(body)  # defusedxml blocks XXE/entity expansion
    except Exception:
        raise HTTPException(status_code=400, detail="invalid_xml")
    if not root.tag.lower().endswith("envelope"):
        raise HTTPException(status_code=400, detail="invalid_soap")
    return {"status": "ok"}`},
		},
	}
}

func playbookHeaders() Playbook {
	return Playbook{
		Category: CategoryHeaders,
		Title:    "Missing Security Headers",
		Summary:  "set HSTS, CSP, X-Content-Type-Options, frame protection, Referrer-Policy, and Permissions-Policy at the edge and in the app to reduce downgrade/clickjacking/MIME-sniffing risk",
		Virtual: []Artifact{
			{Lang: LangShield, Title: "Sift Shield policy: enforce response security headers", Code: `# shield.policy.yaml
mode: inline
upstream: ${UPSTREAM_URL}
response_headers:
  set:
    Strict-Transport-Security: "max-age=31536000; includeSubDomains; preload"
    Content-Security-Policy: "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'"
    X-Content-Type-Options: "nosniff"
    X-Frame-Options: "DENY"
    Referrer-Policy: "no-referrer"
    Permissions-Policy: "geolocation=(), microphone=(), camera=()"
    Cache-Control: "no-store"
  remove:
    - Server
    - X-Powered-By`},
			{Lang: LangNginx, Title: "Nginx: add standard security headers", Code: `server {
    listen 443 ssl http2;
    server_name api.example.com;

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;
    add_header Content-Security-Policy "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header Referrer-Policy "no-referrer" always;
    add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;
    add_header Cache-Control "no-store" always;
    proxy_hide_header Server;
    proxy_hide_header X-Powered-By;

    location / { proxy_pass https://api_upstream; }
}`},
			{Lang: LangEnvoy, Title: "Envoy: response headers via local_reply/route response_headers_to_add", Code: `route_config:
  name: local
  response_headers_to_add:
  - header: { key: Strict-Transport-Security, value: "max-age=31536000; includeSubDomains; preload" }
    append_action: OVERWRITE_IF_EXISTS_OR_ADD
  - header: { key: Content-Security-Policy, value: "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'" }
    append_action: OVERWRITE_IF_EXISTS_OR_ADD
  - header: { key: X-Content-Type-Options, value: "nosniff" }
    append_action: OVERWRITE_IF_EXISTS_OR_ADD
  - header: { key: X-Frame-Options, value: "DENY" }
    append_action: OVERWRITE_IF_EXISTS_OR_ADD
  - header: { key: Referrer-Policy, value: "no-referrer" }
    append_action: OVERWRITE_IF_EXISTS_OR_ADD
  - header: { key: Permissions-Policy, value: "geolocation=(), microphone=(), camera=()" }
    append_action: OVERWRITE_IF_EXISTS_OR_ADD
  response_headers_to_remove: ["server", "x-powered-by"]`},
		},
		Code: []Artifact{
			{Lang: LangGo, Title: "Go: middleware to set security headers", Code: `package middleware

import "net/http"

func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		h.Set("Cache-Control", "no-store")
		h.Del("Server")
		next.ServeHTTP(w, r)
	})
}`},
			{Lang: LangJava, Title: "Java (Spring Security): default security headers", Code: `@Bean
SecurityFilterChain headers(HttpSecurity http) throws Exception {
    http.headers(h -> h
        .contentSecurityPolicy(csp -> csp.policyDirectives("default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'"))
        .httpStrictTransportSecurity(hsts -> hsts.includeSubDomains(true).preload(true).maxAgeInSeconds(31536000))
        .frameOptions(frame -> frame.deny())
        .contentTypeOptions(Customizer.withDefaults())
        .referrerPolicy(r -> r.policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.NO_REFERRER))
        .permissionsPolicy(p -> p.policy("geolocation=(), microphone=(), camera=()"))
    );
    return http.build();
}`},
			{Lang: LangNode, Title: "Node.js (Express): helmet-style security headers (no deps)", Code: `export function securityHeaders(req, res, next) {
  res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload");
  res.setHeader("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Permissions-Policy", "geolocation=(), microphone=(), camera=()");
  res.setHeader("Cache-Control", "no-store");
  res.removeHeader("X-Powered-By");
  next();
}

app.use(securityHeaders);`},
			{Lang: LangPython, Title: "Python (FastAPI): middleware for security headers", Code: `from fastapi import FastAPI, Request

app = FastAPI()

@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    h = response.headers
    h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains; preload"
    h["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'"
    h["X-Content-Type-Options"] = "nosniff"
    h["X-Frame-Options"] = "DENY"
    h["Referrer-Policy"] = "no-referrer"
    h["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    h["Cache-Control"] = "no-store"
    if "server" in h: del h["server"]
    return response`},
		},
	}
}
