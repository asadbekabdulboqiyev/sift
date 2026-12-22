# Web dashboard

The real-time web dashboard: modes, auth, endpoints and operations.

> Moved out of the repository README on 2026-12-22 without changes to the
> content, so the README can stay a short landing page. Links were rewritten
> only to keep resolving from this location.

## Web Dashboard

### Institutional CISO console (v3.0.1-sovereign-apex)

The dashboard is the operator console of the platform: a left navigation rail (240 px, collapsible to 64 px), a sticky command bar with the workspace role trigger, the live posture (AIR-GAP, SIGNER, QUORUM, CIRCUIT), the workspace pill, a Dark/Light segmented switch and the EMERGENCY STOP, and a 1440 px workspace grid of KPI cards, split forms and live telemetry.

The workspace role switcher opens from the top-left trigger, with `Alt+M`, or on first launch: two collectible vertical cards (300x440, double-hairline frame, corner indices, inline engraved SVG portraits) present the two postures - **The Institution** (Institutional Banking, Obsidian Navy + Sovereign Gold) and **The Operator** (Standalone Engineering, Carbon Graphite + Cyan-Emerald). Selecting one persists `ss_mode`/`ss_vibe` and shifts the console accent tokens with a 200 ms transition; it also switches the workspace itself - the institutional seat keeps the fleet/governance/certificate cards, the operator seat hides them and moves the direct load runner to the top with its CLI preview and JSON/HTML report export - while every security gate stays armed in both. The Institutional CISO Overview leads with four posture cards (assurance grade, verification suite, inline gateway & circuit, governance & compliance), one inline assessment bar and a monospace audit stream fed by the certificate history, the shield counters and the live BAS stages. The shell keeps every existing panel and binding; the look is Tactical Obsidian Dark or Swiss-Banking Light. The institutional seat also carries the interactive Bank Service Topology & Attack Graph: a pure-SVG kill-chain map whose nodes are coloured from the fleet, shield and BAS feeds, and whose inspector drawer shows the auto-generated virtual patch with Go/Java/Node/Python/Nginx remediation tabs.

Sift 360° — 1-Click Security & Capacity Audit
The dashboard features **Sift 360° — 1-Click Full Audit** with a large target URL input (any `http(s)` target) and mode selection:
- **Passive** — non-intrusive checks only (no active load/breaking-point test); safe for passive assessment, capacity reported as skipped/not measured.
- **Standard** — requires explicit authorization confirmation and may run an active load/breaking-point test.

On start, an animated 4-stage progress tracker runs: **1. Scanning Security → 2. Testing Load Limit → 3. Calculating Resilience → 4. Sealing VPMP Certificate** (load stage is skipped in Passive). The Executive Audit Scorecard shows evidence-based split scores (including coverage), a resilience gauge (Green/Yellow/Red), breaking point/capacity in plain language (when measured), and **every detected weakness as an individual detailed finding** with source, evidence, business impact, and fix instructions, plus **prioritized recommended action notes** (included in sealed reports), **Download Signed JSON/HTML/PDF**, **Print / Export Verified Report**, and a verifiable VPMP badge/QR preview.

Quick actions: **Use VoltStore demo** (`http://127.0.0.1:8090`) and **Test 100-point demo site** (`http://127.0.0.1:8095`) to prefill/run a standard authorized audit against the local 100-point example target (start it first; see `examples/perfect_demo_site/`). Visual step-by-step guide (real screenshots): `http://127.0.0.1:8095/guide`.

Live progress: SSE (`/api/audit-360/stream?job_id=`) with polling fallback (`/api/audit-360/status?job_id=`). Safety/no-fabrication: cross-origin state-changing requests rejected, Standard requires authorization, unavailable metrics explicitly labeled. If a target refuses load traffic, capacity is reported as not measurable (see below).

#### Verifying a sealed 360° report

A downloaded report is sealed with Ed25519 over a SHA-256 digest of a canonical payload (`sift.audit360/v2`); the certificate id is the first 16 bytes of that digest. The dashboard seals every run with a persistent identity at `$SIFT_HOME/audit360-key.pem` (created on first use, mode `0600`), so all reports from one install name the same key.

```bash
# Intact? Recomputes the digest and checks the signature from the report alone.
sift audit360 verify report.json

# Intact and attributable? Also requires the signer to be the key you trust.
sift audit360 verify report.json --key <signer-pubkey-hex>

sift audit360 verify report.json --json     # machine-readable verdict
sift audit360 verify report.json --quiet    # exit code only
```

Any edit to a score, a finding, a note or the timestamp changes the payload and fails the check (exit `1`). The signer public key travels **inside** the signed payload, so without `--key` the answer is "this file is intact" — not "this came from Sift". Pin the key out of band to get attribution; the CLI prints that caveat instead of implying more than it proved. Reports sealed by earlier releases (per-run keys) still verify, because the payload and signature format are unchanged.

Start the dashboard:
```bash
sift dashboard
# default: http://127.0.0.1:8888
```

#### Auditing a target that refuses the audit traffic
If the target answers the load generator with `403`/`401`/`407`/`429` for the majority of requests, the ramp measured an access gate, not service capacity. Sift 360° says so explicitly: the scorecard reports *"Capacity not measurable: target refused load (HTTP 403)"*, no breaking point or throughput figure is claimed, and the report includes a medium finding naming the status code with remediation. The JSON report exposes `capacity_blocked`, `blocked_status` and `blocked_share_pct` for automation.

The bundled demo store launched from the dashboard runs with VeriGate protection ON, so it is deliberately in this category. To measure real capacity against it, run the store without protection and audit it again:

```bash
```

Run a test and control/view it in dashboard mode:
```bash
sift run --url https://api.example.com --users 50 --duration 60 --mode dashboard -listen 127.0.0.1:8888
```

### Overview / Run Console
![Dashboard Overview and Run Console](images/01-overview-run-console.png)

### Report View
![Dashboard Report View](images/03-report.png)

### Insights (5th section — New Features)
![Dashboard Insights — Correlation and Analysis](images/02-insights-2.png)

### Security Scanners
![Dashboard Security Scanners](images/04-security-1.png)
![Dashboard Security Scanner Results](images/04-security-2.png)

### Certificate / Attestation
![Dashboard Certificate and Attestation](images/05-certificate.png)

### Admin
![Dashboard Admin](images/06-admin.png)

### Capabilities
- Live telemetry: RPS, latency percentiles, status/error trends
- Run control and history
- **Report** view: latest completed run rendered inline (dashboard history)
- **Insights** view:
  - Digital Twin: load latest run data, fit model, run/simulate scenarios
  - X-Ray: capability detection and correlation helpers
- Scanner/security panels (OWASP, pentest, crawl, fuzz, subdomains, ports, TLS, JWT, GraphQL, WebSocket, etc.) with **toggle-button options** (e.g. Passive/Intrusive/Dry run) instead of checklists
- Refined UI interactions/animations (tooltips, running indicators) and improved **Certificate** tab/button styling
- Operational endpoints: `/healthz`, `/readyz`, `/metrics`
- Attestation/evidence views and bundle download/verification (where available)

### UI Tips
- After upgrading binaries, restart the dashboard process and hard refresh the browser (`Cmd+Shift+R` on macOS).
- Common shortcuts: **Report** (`4`), **Insights** (`5`, 5th section — new features) in the dashboard UI.

### Dashboard authentication

Both dashboard entry points take bearer tokens, SHA-256 API-key hashes, allowed
origins (CSRF), OIDC issuer/client pairs, RBAC role assignments and per-IP rate
limits. The standalone `sift dashboard` binary uses `-auth-*` flags;
`sift run --mode dashboard` uses `--dashboard-auth-*`. OIDC and RBAC are off by
default.

```bash
# OIDC + RBAC from the run command (RBAC needs --dashboard-auth-oidc):
sift run --url https://api.example.com --users 50 --duration 60 \
  --mode dashboard -listen 127.0.0.1:8888 \
  --dashboard-auth-oidc 'https://issuer.example.com:8443:client-id' \
  --dashboard-auth-rbac 'alice@example.com:admin' \
  --dashboard-auth-rbac-enabled

# The same controls on the standalone binary:
sift dashboard -listen 0.0.0.0:8888 \
  -auth-oidc 'https://issuer.example.com:8443:client-id' \
  -auth-rbac 'alice@example.com:admin' -auth-rbac-enabled \
  -auth-origin https://team.example.com
```

The `issuer:client_id` value splits on the last colon, so an issuer URL with a
port works. Repeat `--dashboard-auth-oidc` / `--dashboard-auth-rbac` for
multiple entries (the last valid OIDC pair wins). Rate limiting uses
`--dashboard-auth-rate-limit`, `--dashboard-auth-rate-burst` and
`--dashboard-auth-trust-proxy`; the last one is only for use behind a trusted
proxy. See `sift run --help` and `sift dashboard --help` for the full list.

OIDC claim values are **not** treated as role names. A signed token carrying
`{"role":"admin"}` cannot grant admin by itself. To let an identity-provider
claim select a local role, map the claim value explicitly with
`--dashboard-auth-oidc-role-map claim=value` (or `-auth-oidc-role-map` on the
standalone binary), repeatable:

```bash
  --dashboard-auth-oidc-role-map 'analyst=viewer' \
  --dashboard-auth-oidc-role-map 'ops=operator'
```

An empty map ignores every claim-derived role (fail closed); unmapped claim
values are ignored; and mapping any claim value to the built-in `admin` role is
rejected. Subject-to-role assignments via `--dashboard-auth-rbac` remain the
operator-controlled way to grant a specific user a role.

Migration note for existing OIDC deployments: before this change a signed
claim such as `{"role":"admin"}` was used directly as a role name. Raw claim
values are now ignored. Operators who relied on that behavior must add an
explicit claim-to-role map (`oidc_role_map` in the JSON config, or the flags
above) or their OIDC users will lose those roles. A role name other than
`admin` can be mapped; mapping to `admin` is refused by design.

VeriGate pass cookies are now `Secure` by default. Plain-HTTP deployments
(including local demos) must opt out explicitly with `SecureCookies: &false`.
The standalone demo does this already. Deployments behind a TLS-terminating
proxy should leave the default intact: the old code keyed `Secure` off
`r.TLS`, which silently dropped the attribute even on HTTPS client traffic.

### Security Notes
- Binding beyond loopback requires explicit credentials: `-auth-token` / `-auth-api-key` on `sift dashboard`, or `--dashboard-auth-token` / `--dashboard-auth-api-key` on `sift run --mode dashboard`. To acknowledge an unauthenticated non-loopback bind (demo only), pass `--insecure` to `sift dashboard` or `--dashboard-insecure` to `sift run --mode dashboard`.
- Review `sift dashboard --help` and deployment settings before exposing the dashboard on a network.
- Insights and control endpoints include request validation/size limits and origin/method checks where applicable; still deploy behind proper auth/network controls.

---
