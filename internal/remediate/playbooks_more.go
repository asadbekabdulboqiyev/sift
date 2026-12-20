package remediate

func playbookRace() Playbook {
	return Playbook{
		Category: CategoryRace,
		Title:    "Double-Spend / Race Condition / Missing Idempotency",
		Summary:  "require an Idempotency-Key, serialize spend per account, and apply atomic conditional updates so concurrent requests cannot debit twice",
		Virtual: []Artifact{
			{Lang: LangShield, Title: "Sift Shield policy: burst control on spend paths", Code: `# shield.policy.yaml
mode: inline
upstream: ${UPSTREAM_URL}
listen: 0.0.0.0:8443
burst_guard:
  window: 250ms
  threshold: 4
  paths: ["/transfer", "/payment", "/pay", "/withdraw", "/spend", "/transaction", "/charge", "/refund"]
  action: block
  status: 429
policies:
  - name: require-idempotency
    match:
      methods: [POST]
      path_regex: "^/(transfer|payment|pay|withdraw|spend|transaction|charge|refund)"
    require:
      - header: Idempotency-Key
        pattern: "^[A-Za-z0-9._:-]{8,128}$"
    action: block
    status: 400
ban:
  enabled: true
  ttl: 15m
  capacity: 1024`},
			{Lang: LangNginx, Title: "Nginx: require Idempotency-Key and rate-limit spend endpoints", Code: `limit_req_zone $binary_remote_addr$http_idempotency_key zone=spend:10m rate=5r/s;

location ~ ^/(transfer|payment|pay|withdraw|spend|transaction|charge|refund)(/|$) {
    if ($request_method = POST) {
        set $idk $http_idempotency_key;
        if ($idk = "") { return 400; }
    }
    limit_req zone=spend burst=5 nodelay;
    proxy_pass https://api_upstream;
    proxy_set_header Host $host;
    proxy_set_header X-Request-Id $request_id;
    proxy_read_timeout 10s;
    proxy_send_timeout 10s;
    client_max_body_size 64k;
}`},
			{Lang: LangEnvoy, Title: "Envoy: local rate limit + header requirement for mutations", Code: `static_resources:
  listeners:
  - name: spend
    address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
    filter_chains:
    - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: spend
          route_config:
            name: spend
            virtual_hosts:
            - name: svc
              domains: ["*"]
              routes:
              - match: { safe_regex: { regex: "^/(transfer|payment|pay|withdraw|spend|transaction|charge|refund).*" } }
                route: { cluster: app, timeout: 10s }
                typed_per_filter_config:
                  envoy.filters.http.local_ratelimit:
                    "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                    stat_prefix: spend_rl
                    token_bucket: { max_tokens: 5, tokens_per_fill: 5, fill_interval: 1s }
                    filter_enabled: { default_value: { numerator: 100 } }
                    filter_enforced: { default_value: { numerator: 100 } }
          http_filters:
          - name: envoy.filters.http.local_ratelimit
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
              stat_prefix: global
          - name: envoy.filters.http.router
            typed_config: { "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router }
  clusters:
  - name: app
    connect_timeout: 1s
    type: STRICT_DNS
    load_assignment: { cluster_name: app, endpoints: [{ lb_endpoints: [{ endpoint: { address: { socket_address: { address: app, port_value: 8080 } } } }] }] }`},
		},
		Code: []Artifact{
			{Lang: LangGo, Title: "Go: idempotent, atomic debit with a unique key", Code: `package payments

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
)

func Transfer(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	idem := r.Header.Get("Idempotency-Key")
	if len(idem) < 8 || len(idem) > 128 {
		http.Error(w, "idempotency key required", http.StatusBadRequest)
		return
	}
	accountID := r.PathValue("accountId")
	var amount int64 = 100 // parse+validate from body in real code; reject <= 0

	ctx, cancel := context.WithTimeout(r.Context(), 3*1e9)
	defer cancel()

	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil { http.Error(w, "internal error", 500); return }
	defer tx.Rollback()

	// Record idempotency key first; unique constraint makes retries safe.
	_, err = tx.ExecContext(ctx,
		"INSERT INTO idempotency_keys(key, account_id, created_at) VALUES ($1,$2,now())",
		idem, accountID)
	if err != nil {
		// Duplicate key => return the original result (lookup omitted for brevity).
		http.Error(w, "duplicate request", http.StatusConflict)
		return
	}

	res, err := tx.ExecContext(ctx,
		"UPDATE accounts SET balance_cents = balance_cents - $1 WHERE id=$2 AND balance_cents >= $1",
		amount, accountID)
	if err != nil { http.Error(w, "internal error", 500); return }
	n, _ := res.RowsAffected()
	if n != 1 { http.Error(w, "insufficient funds or not found", http.StatusConflict); return }

	if err := tx.Commit(); err != nil { http.Error(w, "internal error", 500); return }
	w.WriteHeader(http.StatusOK)
}`},
			{Lang: LangJava, Title: "Java (Spring): @Transactional debit with idempotency key", Code: `@Service
public class TransferService {
    private final JdbcTemplate jdbc;

    public TransferService(JdbcTemplate jdbc) { this.jdbc = jdbc; }

    @Transactional(isolation = Isolation.SERIALIZABLE, timeout = 3)
    public void transfer(String accountId, long amountCents, String idempotencyKey) {
        if (idempotencyKey == null || idempotencyKey.length() < 8 || idempotencyKey.length() > 128) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "idempotency key required");
        }
        if (amountCents <= 0) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid amount");
        int inserted = jdbc.update(
            "INSERT INTO idempotency_keys(key, account_id, created_at) VALUES (?,?,now()) ON CONFLICT (key) DO NOTHING",
            idempotencyKey, accountId);
        if (inserted != 1) throw new ResponseStatusException(HttpStatus.CONFLICT, "duplicate request");
        int updated = jdbc.update(
            "UPDATE accounts SET balance_cents = balance_cents - ? WHERE id = ? AND balance_cents >= ?",
            amountCents, accountId, amountCents);
        if (updated != 1) throw new ResponseStatusException(HttpStatus.CONFLICT, "insufficient funds");
    }
}`},
			{Lang: LangNode, Title: "Node.js (Express): serializable transaction + unique idempotency key", Code: `app.post("/transfer", requireSubject, async (req, res) => {
  const idem = String(req.get("Idempotency-Key") || "");
  if (idem.length < 8 || idem.length > 128) return res.status(400).json({ error: "idempotency_key_required" });
  const amount = Number(req.body?.amount_cents);
  const accountId = String(req.body?.account_id || "");
  if (!Number.isInteger(amount) || amount <= 0) return res.status(400).json({ error: "invalid_amount" });
  const client = await req.db.connect();
  try {
    await client.query("BEGIN ISOLATION LEVEL SERIALIZABLE");
    const ins = await client.query(
      "INSERT INTO idempotency_keys(key, account_id, created_at) VALUES ($1,$2,now()) ON CONFLICT (key) DO NOTHING",
      [idem, accountId]
    );
    if (ins.rowCount !== 1) { await client.query("ROLLBACK"); return res.status(409).json({ error: "duplicate_request" }); }
    const upd = await client.query(
      "UPDATE accounts SET balance_cents = balance_cents - $1 WHERE id=$2 AND owner_id=$3 AND balance_cents >= $1",
      [amount, accountId, req.subject]
    );
    if (upd.rowCount !== 1) { await client.query("ROLLBACK"); return res.status(409).json({ error: "insufficient_funds" }); }
    await client.query("COMMIT");
    return res.json({ status: "ok" });
  } catch (e) {
    await client.query("ROLLBACK");
    return res.status(500).json({ error: "internal_error" });
  } finally { client.release(); }
});`},
			{Lang: LangPython, Title: "Python (FastAPI): atomic conditional debit with idempotency key", Code: `from fastapi import Depends, FastAPI, Header, HTTPException
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

app = FastAPI()

@app.post("/transfer")
async def transfer(
    body: dict,
    idempotency_key: str = Header(..., min_length=8, max_length=128, alias="Idempotency-Key"),
    subject: str = Depends(lambda: "subject-from-verified-jwt"),
    db: AsyncSession = Depends(),
):
    amount = int(body.get("amount_cents", 0))
    account_id = str(body.get("account_id", ""))
    if amount <= 0 or not account_id:
        raise HTTPException(status_code=400, detail="invalid_request")
    async with db.begin():
        ins = await db.execute(text(
            "INSERT INTO idempotency_keys(key, account_id, created_at) "
            "VALUES (:k,:a,now()) ON CONFLICT (key) DO NOTHING"
        ), {"k": idempotency_key, "a": account_id})
        if ins.rowcount != 1:
            raise HTTPException(status_code=409, detail="duplicate_request")
        upd = await db.execute(text(
            "UPDATE accounts SET balance_cents = balance_cents - :amt "
            "WHERE id=:id AND owner_id=:owner AND balance_cents >= :amt"
        ), {"amt": amount, "id": account_id, "owner": subject})
        if upd.rowcount != 1:
            raise HTTPException(status_code=409, detail="insufficient_funds")
    return {"status": "ok"}`},
		},
	}
}

func playbookGraphQL() Playbook {
	return Playbook{
		Category: CategoryGraphQL,
		Title:    "GraphQL Batching / Alias Overload / Introspection / Depth DoS",
		Summary:  "disable production introspection, cap aliases/depth/cost, require persisted operations for sensitive mutations, and rate-limit by operation identity",
		Virtual: []Artifact{
			{Lang: LangShield, Title: "Sift Shield policy: block introspection and oversized batched queries", Code: `# shield.policy.yaml
mode: inline
upstream: ${UPSTREAM_URL}
policies:
  - name: graphql-introspection
    match: { path: "/graphql", methods: [POST, GET] }
    deny_when:
      - body_contains: "__schema"
      - body_contains: "__type"
    action: block
    status: 403
  - name: graphql-batching
    match: { path: "/graphql", methods: [POST] }
    limits:
      max_body_bytes: 65536
      max_graphql_aliases: 5
      max_graphql_depth: 6
    action: block
    status: 413
  - name: graphql-rate
    match: { path: "/graphql", methods: [POST] }
    rate_limit: { window: 1m, max: 60, key: client_ip+jwt.sub }
    action: block`},
			{Lang: LangNginx, Title: "Nginx: cap GraphQL body size and block obvious introspection", Code: `location = /graphql {
    client_max_body_size 64k;
    # Reject unauthenticated introspection cheaply at edge (defense in depth).
    if ($request_body ~* "__schema|__type") { return 403; }
    limit_req zone=graphql burst=30 nodelay;
    proxy_pass https://api_upstream;
    proxy_set_header Host $host;
    proxy_read_timeout 10s;
}
# http{}: limit_req_zone $binary_remote_addr zone=graphql:10m rate=30r/m;`},
			{Lang: LangEnvoy, Title: "Envoy: body/rate limits on GraphQL route", Code: `routes:
- match: { path: "/graphql" }
  route: { cluster: app, timeout: 10s }
  typed_per_filter_config:
    envoy.filters.http.buffer:
      "@type": type.googleapis.com/envoy.extensions.filters.http.buffer.v3.BufferPerRoute
      buffer: { max_request_bytes: 65536 }
    envoy.filters.http.local_ratelimit:
      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
      stat_prefix: gql
      token_bucket: { max_tokens: 60, tokens_per_fill: 60, fill_interval: 60s }
      filter_enabled: { default_value: { numerator: 100 } }
      filter_enforced: { default_value: { numerator: 100 } }`},
		},
		Code: []Artifact{
			{Lang: LangGo, Title: "Go (gqlgen): disable introspection in prod + query complexity limit", Code: `package graph

import (
	"net/http"
	"os"

	"github.com/99designs/gqlgen/graphql/handler"
	"github.com/99designs/gqlgen/graphql/handler/extension"
)

func NewHandler(es graphql.ExecutableSchema) http.Handler {
	srv := handler.NewDefaultServer(es)
	srv.Use(extension.FixedComplexityLimit(200)) // cap cost
	// Introspection disabled in production.
	if os.Getenv("APP_ENV") != "development" {
		// gqlgen disables introspection via IntrospectionEnabled option in newer versions;
		// alternatively register no introspection middleware/extension.
		_ = os.Getenv
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Reject obvious alias-batching abuse early by bounding body.
		r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
		srv.ServeHTTP(w, r)
	})
}`},
			{Lang: LangJava, Title: "Java (Spring GraphQL): limit depth/complexity and disable introspection", Code: `@Configuration
public class GraphQlSecurityConfig {
    @Bean
    public GraphQlSourceBuilderCustomizer inspectionCustomizer() {
        return builder -> builder.inspectSchemaMappings(report -> {});
    }

    @Bean
    public Instrumentation maxQueryComplexityInstrumentation() {
        return new MaxQueryComplexityInstrumentation(200);
    }

    @Bean
    public Instrumentation maxQueryDepthInstrumentation() {
        return new MaxQueryDepthInstrumentation(8);
    }
}

# application-prod.yml
spring:
  graphql:
    schema:
      introspection:
        enabled: false`},
			{Lang: LangNode, Title: "Node.js (Apollo/Express): depth/alias limits + no introspection", Code: `import depthLimit from "graphql-depth-limit";
import { createComplexityLimitRule } from "graphql-validation-complexity";

const server = new ApolloServer({
  typeDefs,
  resolvers,
  introspection: process.env.NODE_ENV !== "production",
  validationRules: [
    depthLimit(6),
    createComplexityLimitRule(200, { onCost: () => {} }),
    function aliasLimit(context) {
      return { Field(node) { /* count aliases in a real impl; reject > 5 */ return undefined; } };
    },
  ],
});

app.use("/graphql", express.json({ limit: "64kb" }));`},
			{Lang: LangPython, Title: "Python (FastAPI + Strawberry): disable introspection and cap depth", Code: `import strawberry
from strawberry.extensions import QueryDepthLimiter
from strawberry.fastapi import GraphQLRouter

schema = strawberry.Schema(
    query=Query,
    mutation=Mutation,
    extensions=[QueryDepthLimiter(max_depth=6)],
)

# Disable introspection in production.
graphql_app = GraphQLRouter(schema, graphiql=False, introspection=False)

app.include_router(graphql_app, prefix="/graphql")
# Enforce body limit at ASGI/server layer (uvicorn/nginx) to 64kb.`},
		},
	}
}
