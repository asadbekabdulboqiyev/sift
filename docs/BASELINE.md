# Signed Baselines & Drift Gate (`sift baseline`)

Sift emits strong per-run evidence, but a single run cannot answer **"is this
result good?"**. `sift baseline` turns one golden run into an Ed25519-signed,
tamper-evident reference and treats later runs as CI decisions.

It deliberately reuses `internal/report.Compare` for every latency, request,
error and throughput delta. The new code only adds signing, storage and the
threshold policy on top of that result.

## Quick start

```bash
# Capture the golden run and sign it. The operator key is created on first use.
sift run --url https://api.example.com --users 100 --duration 60 --name golden
sift baseline save --name golden --report reports/golden_*.json

# Gate a candidate run. Pin the signer in CI.
sift baseline check --report reports/candidate_*.json --name golden \
  --key /secure/sift-baseline-pub.pem

# Inspect the store and verify integrity only.
sift baseline list
sift baseline verify --name golden --key /secure/sift-baseline-pub.pem
```

## Commands

| Command | Purpose |
|---|---|
| `save --name <name> --report <path> [--key <pem>]` | Sign a report snapshot and publish it atomically |
| `check --report <path> [--name <name>] [--key <pem>] [limits] [--strict]` | Compare with a baseline and return a CI gate |
| `list` | List names, short digests and creation dates |
| `verify --name <name> [--key <pem>]` | Verify signature and integrity without comparing |

If `--name` is omitted for `check`, the most recently modified baseline is
selected. Names may contain only `A–Z a–z 0–9 . _ -`; traversal and hidden names
are rejected. State lives under `$SIFT_HOME/baselines` (default `~/.sift`).

## Thresholds

| Limit | Default | Flag | Effect when exceeded |
|---|---|---|---|
| p95 latency increase | 10 % | `--max-p95-pct` | FAIL |
| p99 latency increase | 20 % | `--max-p99-pct` | FAIL |
| error-rate increase | 1.0 percentage points | `--max-error-pct` | FAIL |
| RPS drop | 10 % | `--min-rps-pct` | FAIL |
| request-count drop | 20 % | not CLI-configurable | FAIL |
| severity regression | 0 | not CLI-configurable | FAIL when findings exist |
| `report.Compare` grade D/F | advisory | — | WARN only |

A delta between 80 % of a limit and the limit itself produces WARN. `--strict`
turns WARN into FAIL. All configurable limits must be finite non-negative
numbers: `NaN`, `Inf` and negative values are rejected with exit code 2 so a
misconfigured CI variable cannot silently disable the gate.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | PASS, WARN (without `--strict`), or a successful read-only command |
| 1 | FAIL: threshold breach, invalid signature, signer-pin mismatch, strict-mode warning, or invalid entries found by `list` |
| 2 | Usage or infrastructure error: missing file, bad flag, oversized input, empty store |

## Trust model

The envelope carries its own Ed25519 public key, so `verify` can prove that the
snapshot was not modified since it was signed. That alone does **not** establish
who signed it. `check` and `verify` therefore accept `--key <pem>` to pin the
expected signer; a mismatch is a hard FAIL with the real signature reported as
valid, so operators can tell identity failure from integrity failure.

Without `--key`, the command prints an explicit warning on stderr: in that mode
any holder of a self-signed key can create a baseline. CI should always pin.
`--key ""` or `--key "   "` is rejected rather than silently treated as "no
pin".

## Threat model and mitigations

| Threat | Mitigation |
|---|---|
| Tampered golden run | Canonical JSON (signature field excluded) is signed with Ed25519; `Store.Load` verifies before any comparison |
| Wrong signer accepted | `--key` pinning on `check` and `verify`; empty explicit pin rejected |
| CI gate disabled by `NaN`/`Inf` | Rejected at CLI parse and again fail-closed in `classify` and `validateThresholds` |
| Path traversal / symlink store escape | Strict name allow-list, `Lstat` regular-file check, `SameFile` binding between validation and read, symlinks skipped by `list`/`Latest` |
| Half-written or world-readable baseline | Atomic `tmp` + fsync + rename + dir sync; mode `0600`, store directory `0700` |
| Memory exhaustion from a hostile report | `LoadReportLimited` bounds report reads; envelope writes and reads share one 8 MiB limit |
| Misleading failure diagnostics | Artificial verdicts carry explicit signature status and real digest/signer where known |

## Known limitations

- `report.Report` has no security-findings field yet. `Snapshot.SecurityAvailable`
  is `false`, so the severity rule is skipped and shown as `N/A (skipped)` rather
  than silently passed.
- p50/avg latency have no dedicated hard limit; they influence the advisory
  `report.Compare` grade only.
- The store directory is local operator state. An attacker with write access to
  `$SIFT_HOME` can replace both baselines and the default signing key; pin the
  public key from outside that directory in CI.
- `internal/attest.LoadOrCreateKeypairPEM` does not re-check the permissions of
  a pre-existing key file. Keep signing keys at `0600`.
