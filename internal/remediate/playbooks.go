package remediate

func playbookBOLA() Playbook {
	return Playbook{
		Category: CategoryBOLA,
		Title:    "Broken Object / Function Level Authorization (BOLA/IDOR)",
		Summary:  "enforce object ownership on every identifier, deny by default, and virtual-patch by blocking cross-tenant ID access at the gateway until code is fixed",
		Virtual: []Artifact{
			{
				Lang:  LangShield,
				Title: "Sift Shield policy: block IDOR probes and ban abusive clients",
				Code: `# shield.policy.yaml
mode: inline
upstream: ${UPSTREAM_URL}
listen: 0.0.0.0:8443
ban:
  enabled: true
  ttl: 15m
  capacity: 1024
policies:
  - name: object-id-enforcement
    match:
      methods: [GET, PUT, PATCH, DELETE]
      path_regex: "^/api/v1/(accounts|payments|cards|profiles)/[^/]+"
    require:
      - header: Authorization
        pattern: "^Bearer [A-Za-z0-9._-]+$"
    deny_when:
      - jwt_claim_not_equal_path_param:
          claim: sub
          param: "owner_id"
    action: block
    status: 403
  - name: bola-burst-ban
    match:
      path_regex: "^/api/v1/.*/[0-9a-fA-F-]{8,}"
    rate_limit:
      window: 1m
      max: 60
      key: client_ip+jwt.sub
    action: ban
audit:
  enabled: true
  path: /var/log/sift/shield-audit.jsonl`,
			},
			{
				Lang:  LangNginx,
				Title: "Nginx: enforce auth and strip spoofed identity headers",
				Code: `location ~ ^/api/v1/(accounts|payments|cards|profiles)/ {
    if ($http_authorization = "") { return 401; }
    # Never trust client-supplied identity headers.
    proxy_set_header X-User-Id "";
    proxy_set_header X-Account-Id "";

    # Basic object-id shape gate (UUID/number) before upstream.
    if ($uri !~ "^/api/v1/[a-z]+/[A-Za-z0-9._:-]{1,64}(/|$)") { return 400; }

    limit_req zone=per_subject burst=20 nodelay;
    proxy_pass https://api_upstream;
    proxy_set_header Host $host;
    proxy_set_header X-Request-Id $request_id;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}

# define in http{}: limit_req_zone $http_authorization zone=per_subject:10m rate=30r/m;`,
			},
			{
				Lang:  LangEnvoy,
				Title: "Envoy: RBAC + JWT claim-to-path guard and rate limit",
				Code: `static_resources:
  listeners:
  - name: api
    address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
    filter_chains:
    - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: api
          route_config:
            name: local
            virtual_hosts:
            - name: svc
              domains: ["*"]
              routes:
              - match: { safe_regex: { regex: "^/api/v1/(accounts|payments|cards|profiles)/.*" } }
                route: { cluster: app }
          http_filters:
          - name: envoy.filters.http.jwt_authn
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
              providers:
                issuer:
                  issuer: "https://auth.example.com"
                  remote_jwks: { http_uri: { uri: "https://auth.example.com/.well-known/jwks.json", cluster: jwks, timeout: 2s } }
                  forward: true
              rules:
              - match: { prefix: "/api/v1" }
                requires: { provider_name: issuer }
          - name: envoy.filters.http.rbac
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC
              rules:
                action: ALLOW
                policies:
                  owner-only:
                    permissions: [{ any: true }]
                    principals:
                    - metadata:
                        filter: envoy.filters.http.jwt_authn
                        path: [{ key: jwt_payload }, { key: sub }]
                        value: { string_match: { safe_regex: { regex: ".+" } } }
          - name: envoy.filters.http.local_ratelimit
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
              stat_prefix: per_route
              token_bucket: { max_tokens: 60, tokens_per_fill: 60, fill_interval: 60s }
              filter_enabled: { default_value: { numerator: 100 } }
              filter_enforced: { default_value: { numerator: 100 } }
          - name: envoy.filters.http.router
            typed_config: { "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router }
  clusters:
  - name: app
    connect_timeout: 1s
    type: STRICT_DNS
    load_assignment: { cluster_name: app, endpoints: [{ lb_endpoints: [{ endpoint: { address: { socket_address: { address: app, port_value: 8080 } } } }] }] }
  - name: jwks
    connect_timeout: 1s
    type: STRICT_DNS
    load_assignment: { cluster_name: jwks, endpoints: [{ lb_endpoints: [{ endpoint: { address: { socket_address: { address: auth.example.com, port_value: 443 } } } }] }] }`,
			},
		},
		Code: []Artifact{
			{
				Lang:  LangGo,
				Title: "Go: ownership check on every object read",
				Code: `package account

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
)

type ctxKey string

const subjectKey ctxKey = "subject"

func SubjectFromContext(ctx context.Context) (string, bool) {
	v, ok := ctx.Value(subjectKey).(string)
	return v, ok && v != ""
}

func GetAccount(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	subject, ok := SubjectFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	accountID := r.PathValue("id")
	if accountID == "" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	// Enforce ownership in the data query (deny-by-default).
	const q = "SELECT id, owner_id, balance_cents FROM accounts WHERE id = $1 AND owner_id = $2"
	var id, owner string
	var balance int64
	err := db.QueryRowContext(r.Context(), q, accountID, subject).Scan(&id, &owner, &balance)
	if errors.Is(err, sql.ErrNoRows) {
		// Do not reveal whether the object exists.
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	_ = id; _ = owner; _ = balance
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("{\"status\":\"ok\"}"))
}`,
			},
			{
				Lang:  LangJava,
				Title: "Java (Spring Boot): method security with ownership check",
				Code: `@RestController
@RequestMapping("/api/v1/accounts")
public class AccountController {
    private final AccountRepository accounts;

    public AccountController(AccountRepository accounts) {
        this.accounts = accounts;
    }

    @GetMapping("/{accountId}")
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<AccountDto> getAccount(@PathVariable String accountId,
                                                 Authentication auth) {
        String subject = auth.getName();
        // Ownership enforced in query: never fetch-then-compare without binding subject.
        Account account = accounts.findByIdAndOwnerId(accountId, subject)
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
        return ResponseEntity.ok(AccountDto.from(account));
    }
}

public interface AccountRepository extends JpaRepository<Account, String> {
    Optional<Account> findByIdAndOwnerId(String id, String ownerId);
}`,
			},
			{
				Lang:  LangNode,
				Title: "Node.js (Express): ownership middleware + parameterized query",
				Code: `import express from "express";

const app = express();
app.use(express.json({ limit: "100kb" }));

function requireSubject(req, res, next) {
  const subject = req.auth && req.auth.sub;
  if (!subject) return res.status(401).json({ error: "unauthorized" });
  req.subject = subject;
  next();
}

app.get("/api/v1/accounts/:id", requireSubject, async (req, res) => {
  const accountId = String(req.params.id || "");
  if (!/^[A-Za-z0-9._:-]{1,64}$/.test(accountId)) {
    return res.status(400).json({ error: "invalid_id" });
  }
  // Ownership bound in SQL; never return an object owned by another subject.
  const { rows } = await req.db.query(
    "SELECT id, owner_id, balance_cents FROM accounts WHERE id = $1 AND owner_id = $2",
    [accountId, req.subject]
  );
  if (rows.length === 0) return res.status(404).json({ error: "not_found" });
  return res.json({ id: rows[0].id, balance_cents: rows[0].balance_cents });
});`,
			},
			{
				Lang:  LangPython,
				Title: "Python (FastAPI): owner-bound query with validated ID",
				Code: `from fastapi import Depends, FastAPI, HTTPException, Path
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

app = FastAPI()

class AccountOut(BaseModel):
    id: str
    balance_cents: int

def get_subject() -> str:
    # Replace with verified JWT/OIDC subject extraction.
    raise HTTPException(status_code=401, detail="unauthorized")

@app.get("/api/v1/accounts/{account_id}", response_model=AccountOut)
async def get_account(
    account_id: str = Path(..., min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._:-]+$"),
    subject: str = Depends(get_subject),
    db: AsyncSession = Depends(),
):
    q = text("SELECT id, balance_cents FROM accounts WHERE id = :id AND owner_id = :owner")
    row = (await db.execute(q, {"id": account_id, "owner": subject})).mappings().first()
    if row is None:
        # 404 hides existence to prevent object enumeration.
        raise HTTPException(status_code=404, detail="not_found")
    return AccountOut(id=row["id"], balance_cents=row["balance_cents"])`,
			},
		},
	}
}
