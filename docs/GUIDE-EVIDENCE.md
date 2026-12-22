# Evidence, authorization and the Go library

Certificates, baselines, VPMP bundles, the demo stack and the library API.

> Moved out of the repository README on 2026-12-22 without changes to the
> content, so the README can stay a short landing page. Links were rewritten
> only to keep resolving from this location.

## Authorization, Audit, Certificates, and Admin Controls

Sift includes controls for approved testing workflows and traceability.

![Dashboard Certificate and Attestation](images/05-certificate.png)

### Authorization and Audit
```bash
# Record an authorization
sift authorize add --pattern example.com --approver ciso@corp --ticket SEC-77 --until 2026-12-01T00:00:00Z --reason "approved test"

# Use authorization ticket
sift run --url https://example.com --users 100 --duration 30 --authorized SEC-77
sift pentest --target https://example.com --authorized SEC-77

# Audit trail
sift audit show --limit 20
sift audit verify
```

### Certificates and Keys
```bash
sift keygen --help
sift certificate --help
sift verify --help
```

### Local Admin Controls
```bash
sift admin --help
```
Use for local admin-related workflows (e.g. status/code/unlock/lock behavior, as implemented by the command).

See `docs/AUTHORIZATION.md` for policy details.

---

## Signed Baselines & Drift Gate (`baseline`)

Sift produces a lot of evidence, but a single run cannot answer "is this result good?". `baseline` turns a golden run into an Ed25519-signed, tamper-evident reference and compares every later run against it — a decision layer for CI.

```bash
# 1. Capture a golden run, signed with your operator key (created on first use)
sift run --url https://api.example.com --users 100 --duration 60 --name golden
sift baseline save --name golden --report reports/golden_*.json

# 2. Gate a later run (exit 0 PASS/WARN, exit 1 FAIL, exit 2 error)
sift baseline check --report reports/candidate_*.json --name golden
# Strict mode: warnings also fail the gate
sift baseline check --report reports/candidate_*.json --name golden --strict

# Inspect and verify integrity
sift baseline list
sift baseline verify --name golden
```

The check enforces hard limits on p95/p99 latency, error-rate increase, RPS drop and request-count drop. Any positive regression in a compared metric — including p50/avg, even when `report.Compare` grades it A — produces an advisory WARN; it never overrides a hard limit, but `--strict` turns WARN into FAIL. Latency, error-rate and RPS limits are configurable with `--max-p95-pct`, `--max-p99-pct`, `--max-error-pct` and `--min-rps-pct`; request-drop (20%) and severity limits keep their defaults. Use `--strict` to make warnings fail CI, and pass `--key <pem>` to pin the trusted signer — without a pin the gate warns because any self-signed baseline would otherwise be trusted. Limits must be finite non-negative numbers: `NaN`/`Inf` are rejected so a CI value cannot silently disable the gate. A modified baseline fails closed: the signature is verified before any comparison, so a tampered golden run can never silently approve a regression. Baselines are stored atomically with `0600` permissions; names are restricted to safe path characters.

`baseline` reuses the existing `report.Compare` engine and the `attest` Ed25519 key utilities — it adds no parallel comparison or signing implementation. Full guide: [`docs/BASELINE.md`](BASELINE.md).

---

## Verifiable Evidence (VPMP v1)

Sift can emit cryptographically verifiable evidence bundles for runs.
`vpmp/v1` bundles verify forever; `vpmp/v2` adds a signed target witness (per-epoch nonce and arrival count) that the verifier bounds the samples by.

![Dashboard Certificate and Attestation](images/05-certificate.png)

### Example Workflow
```bash
# Generate key material
sift keygen --out operator.key

# Run with bundle emission
sift run --url http://localhost:8080/health --profile steady --target-rps 100 --users 20 --duration 30 \
  --coordinated-omission --emit-bundle run.bundle.json --bundle-key operator.key

# Verify bundle
sift verify --bundle run.bundle.json --samples run.bundle.json.samples.jsonl
```

### Verification Options
- **CLI:** `sift verify`
- **Pin the signer:** `sift verify --bundle … --expect-key <hex>` (a wrong key fails)
- **Dashboard:** bundle metadata/download/verification workflows (where available)
- **Independent browser verifier:** `docs/VERIFIER.html` (offline-capable asset)
- **Node-based verifier tooling:** `web/verifier/verify-cli.mjs` and related scripts (if Node.js is installed)

References: `docs/VPMP-RFC.md`, `docs/EXPLAINER.md`, `docs/VERIFIER.html`.

---

## VeriGate and Demo Store

Sift includes a bundled demo application (**VoltStore**) and **VeriGate** protection features for demonstration and testing.

The demo lives in `examples/demo_store` (it is not a production `sift`
subcommand):

```bash
make demo-store            # run it
make demo-store-protect    # run it with VeriGate protection ON
```

VeriGate demonstrates protective controls such as:
- Rate limiting
- Proof-of-work challenge flows
- IP blocking / enforcement behavior (implementation-dependent)

### 100-Point Demo Site (local, authorized audit target)

A minimal, clean example target for Sift 360° audits is included at `examples/perfect_demo_site/`.

```bash
go run ./examples/perfect_demo_site -addr 127.0.0.1:8095
```

- Serves recommended security headers and simple endpoints (`/`, `/health`, `/guide`)
- Designed for authorized local/controlled verification (no fabricated behavior)
- Dashboard shortcut: **Test 100-point demo site** (prefills `http://127.0.0.1:8095` and runs a standard authorized audit when the target is running)
- **Visual guide (real screenshots, ego-browser):** [http://127.0.0.1:8095/guide](http://127.0.0.1:8095/guide) — step-by-step flow and exact where/what to change for a legitimate 100/100 result
- Text guide: `examples/perfect_demo_site/GUIDE.md` (English) — achieving and interpreting a full 100/100 Sift 360° result with measured evidence

Useful references:
- `docs/VERIGATE.md`
- `examples/demo_store/`
- `examples/perfect_demo_site/`
- `make demo-store`, `make demo-store-protect`, `make demo-sla` (from source repo)

---

## Go Library API

Sift exposes a public Go API for embedding runs in Go programs.

```go
package main

import (
	"context"
	"log"
	"time"

	"github.com/asadbekabdulboqiyev/sift/api"
)

func main() {
	res, err := api.Run(context.Background(), api.Config{
		URL:      "http://localhost:8080/health",
		Users:    100,
		Duration: 30 * time.Second,
		Profile:  "steady",
	})
	if err != nil {
		log.Fatal(err)
	}

	log.Printf("RPS=%.2f P99=%s Errors=%.2f%%", res.RPS, res.P99, res.ErrorRatePct)
}
```

Refer to the `api` package for supported config/result fields and behavior.

---
