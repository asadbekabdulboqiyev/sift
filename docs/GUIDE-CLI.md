# CLI guide

Every command and flag group of the `Sift` CLI.

> Moved out of the repository README on 2026-12-22 without changes to the
> content, so the README can stay a short landing page. Links were rewritten
> only to keep resolving from this location.

## Interactive Mode

Run `sift` without arguments in a terminal to open the interactive menu:

1. **CLI** — Guided/run load test and view report in terminal
2. **WEB** — Open real-time dashboard in browser
3. **AUTH** — Certificate, authorization, audit, and verification workflows
4. **TOOLS** — GitOps reporting
0. **Quit**

Notes:
- **WEB** mode opens the dashboard immediately using default or previously saved settings.
- **TOOLS** options may require external services/credentials (e.g. a GitHub token).

---

## Command Reference

```bash
sift <command> [flags]
sift --help
sift <command> --help
```

### Core Commands

| Command | Description |
|---|---|
| `run` | Load testing (HTTP/gRPC/WebSocket/TCP/UDP via config/scenario support) |
| `replay` | Replay captured traffic from PCAP/HAR |
| `scan` | TLS/WAF/HTTP/security scanning |
| `pentest` | One-command professional security assessment workflow |
| `dashboard` | Real-time web dashboard |
| `master` | Distributed coordinator |
| `worker` | Distributed worker node |
| `simulate` | Capacity digital-twin / what-if simulation from Sift reports (**estimates**) |
| `xray` | Opt-in host observability snapshots and correlation (aggregate, no eBPF loading) |
| `doctor` | Pre-flight deployment diagnostics: fd limits, mlock, key permissions, trust store, clock/NTP skew and `--enterprise` service reachability (Vault, PostgreSQL, S3/MinIO, SIEM); `--json` for automation |

### Individual Security Scanners

| Command | Description |
|---|---|
| `fuzz` | HTTP fuzzing (scope-gated) |
| `dirbust` | Directory/file brute forcing (scope-gated) |
| `jwt` | Offline JWT weakness analysis |
| `graphql` | GraphQL introspection/security checks |
| `websocket` | WebSocket security checks |
| `crawl` | Site crawling and endpoint/form discovery |
| `subdomain` | Passive subdomain enumeration |
| `portscan` | TCP port/service scanning |
| `sslscan` | TLS certificate/configuration analysis |

> Scanner commands share common gate/output flags (command-dependent), such as authorization/policy/audit flags, allowlists, dry-run, rate/budget controls, and JSON output options.

### Trust, Authorization, and Evidence Commands

| Command | Description |
|---|---|
| `authorize` | Manage target authorization policy/approvals |
| `audit` | Show or verify authorization audit trail |
| `keygen` | Generate coordinator/operator key material (Ed25519 PEM) |
| `verify` | Verify VPMP evidence bundles |
| `baseline` | Signed golden-run baselines + CI drift gate (`save`/`check`/`list`/`verify`) |
| `certificate` | Issue/verify signed assessment certificates (`ss-cert/v6`; export `w3c-vc`/`x509-pem`) |
| `quorum` | M-of-N cryptographic approval: `request`/`approve`/`status`/`list`, `split-recovery`/`recover` break-glass |
| `issuer` | Issuer key statements: `init`/`rotate`/`verify`/`show` |
| `translog` | RFC 6962 transparency log: `append`/`sth`/`prove`/`verify`/`anchor`/`witness`/... |

### Other Commands

| Command | Description |
|---|---|
| `admin` | Local admin controls (code/status/unlock/lock, depending on configuration) |
| `fix` | Deterministic AST/rule remediation with a signed fix proof (and `--pr` for GitHub/GitLab) |
| `healthcheck` | Probe a URL for health (container HEALTHCHECK) |
| `license` | Show, activate or verify an Enterprise license (`status`/`activate`/`verify`) |
| `support` | Classify operational failures and build a zero-secret support bundle (`diagnose`/`bundle`) |
| `watchdog` | Supervise one child process: health probe, backoff restart, audit flush, recovery webhook |
| `simulate-attack` | Bounded, non-destructive adversary emulation (sealed report) |
| `iso8583` | ISO 8583 card-switch message engine: `decode`/`fuzz` |
| `intel` | Import signed offline intelligence bundles |
| `help` | Show help |
| `version` | Show version |

---

## Load Testing (`run`)

### Examples

```bash
# Basic HTTP load test
sift run --url https://api.example.com --users 100 --duration 60

# Constant RPS mode
sift run --url https://api.example.com --profile constant-rps --target-rps 1000 --duration 30

# Ramp-up with SLA gate
sift run --url https://api.example.com --profile linear-ramp --users 1000 --ramp-up 30 --duration 90 \
  --expect-p99-ms 200 --expect-error-rate 1

# Staircase: climb the load and find the breaking point (--steps implies --profile step)
sift run --url https://api.example.com --steps 5,10,20,40 --step-duration 10

# Capacity scan: start at 10 users, double each stage and stop when the site breaks
sift run --url https://api.example.com --find-limit --users 10 --step-duration 10

# Same early stop for a hand-written staircase plan
sift run --url https://api.example.com --steps 5,10,20,40 --step-duration 10 --stop-on-crash

# Baseline comparison (regression gate)
sift run --url https://api.example.com --users 50 --duration 30 \
  --compare reports/baseline.json --regress-pct 20

# Run using a scenario file
sift run --config examples/login-flow.yaml

# Dashboard-backed run
sift run --url https://api.example.com --users 50 --duration 60 --mode dashboard -listen 127.0.0.1:8888
```

### Capacity scan (`--find-limit`)

`sift run --url ... --find-limit` turns a run into a staircase that starts at
`--users` and doubles the user count (8 stages by default, `--stages N` to
change it, capped at the user maximum) and stops after the first stage that
crosses a crash threshold
(p99 > 2000 ms or > 5% errors). Every stage prints its own p99 and error rate
with a `safe` / `warning` / `crash` verdict, and the report's Breaking Point
card carries a one-sentence verdict, e.g. *"Measured: breaks at stage 4 (16
users); safe up to 4."* The dashboard exposes the same scan as a single
**Find limit automatically** checkbox on the `step` profile; `--stop-on-crash`
adds the early stop to a hand-written `--steps` plan.

### Common `run` Flags (high-level)

- **Target/config:** `--url`, `--config`, `--name`
- **Load shape:** `--users`, `--duration`, `--ramp-up`, `--profile`, `--target-rps`, `--spike-users`, `--spike-warmup`, `--spike-hold`, `--wave-period`, `--steps`, `--step-duration`, `--find-limit`, `--stages`, `--stop-on-crash`
- **Request:** `--method`, `--data`, `--header "Key=Value"` (repeatable), `--timeout`, `--keep-alive`
- **Accuracy/quality:** `--coordinated-omission`
- **Gates:** `--expect-p99-ms`, `--expect-error-rate`, `--expect-min-rps`, `--compare`, `--regress-pct`
- **Output:** `--report-dir`, `--timeline`, `--quiet`
- **Mode/UI:** `--mode cli|dashboard`, `-listen` / dashboard listen flags as supported

> Use `sift --help` and `sift run --help` for the authoritative, version-specific flag list.

---

## YAML/JSON Scenarios

Sift supports scenario-based execution for repeatable multi-step workflows and complex load shapes.

### Example Scenario

```yaml
name: login-flow
base_url: http://localhost:8080

variables:
  username: user1
  password: pass1

load_profile:
  type: linear-ramp
  users: 100
  duration: 60
  ramp_up: 20
  timeout: 10

steps:
  - name: login
    method: POST
    url: /api/login
    headers:
      Content-Type: application/json
    body: '{"username":"{{username}}","password":"{{password}}"}'
    extract:
      - name: token
        from: json
        path: data.token
    assertions:
      - type: status
        value: "200"
      - type: json_path
        value: data.token

  - name: profile
    method: GET
    url: /api/profile
    headers:
      Authorization: "Bearer {{token}}"

sla:
  max_p99_ms: 300
  max_error_rate_pct: 1
```

### Scenario Features (typical)
- Multi-step request chains per virtual user
- Variable substitution (`{{...}}`)
- Response extraction for later steps
- Assertions (`status`, `json_path`, `regex`, depending on step/context)
- Profile/SLA configuration
- Protocol-specific steps (e.g. HTTP, WebSocket, gRPC, TCP, UDP) depending on scenario schema

See `examples/` for real scenario files (`basic-get.yaml`, `login-flow.yaml`, `spike.yaml`, `grpc-test.yaml`, `websocket-test.yaml`, etc.).

---

## Replay (`replay`)

Replay captured traffic (PCAP/HAR) to reproduce realistic request patterns.

```bash
# Replay HAR at 10x speed
sift replay -input traffic.har -rate 10x

# Replay PCAP with higher concurrency and method filter
sift replay -input capture.pcap -rate 50x -concurrency 50 -methods GET

# Replay against a different target with validation
sift replay -input traffic.har -base-url https://staging.example.com -validate -assert-status 200
```

Common capabilities/flags (see `sift --help`): input file, rate, concurrency, filters, base URL override, assertions/validation, TLS options, output/report options.

---

## Scan (`scan`) and Pentest (`pentest`)

### `scan`
```bash
sift scan -target example.com -all
sift scan -target example.com -tls
sift scan -target example.com -all -json scan.json
```

`scan` focuses on TLS/WAF/HTTP/security-header analysis and fingerprinting-oriented checks.

### `pentest`
```bash
sift pentest --target https://example.com
sift pentest --target https://example.com --depth 3 --format all --verbose
sift pentest --target https://example.com --dry-run
```

`pentest` provides a broader multi-phase workflow (discovery, auth/crawl options, deep checks, enrichment/mapping, and reporting) with a **full per-weakness breakdown**: every discovered issue (headers/TLS/CORS, passive/intrusive/deep/sensitive-file, CVE/NVD, OWASP and other checks) is listed individually with severity, evidence, impact, remediation, and location/parameter/CWE/source/confidence as available across CLI, dashboard, certificates, and all report formats (JSON/HTML/Markdown/professional). Depth, output format, scope, and authenticated/browser options are command-specific; consult `sift pentest --help`.

> **Important:** Always run scans/pentests only with proper authorization and within approved scope.

![Dashboard Security Scanners](images/04-security-1.png)

---
