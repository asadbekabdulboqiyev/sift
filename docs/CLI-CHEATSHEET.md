# Sift CLI Cheat Sheet

> "If you want to do this, run that." Every command below is taken from
> `--help` output. Prose is English; commands are shown exactly as the CLI
> accepts them.

Sift ships as several binaries. The `sift` binary carries most commands; the
others are `sift-dashboard`, `sift-master`, `sift-worker`, `sift-scan` and
`sift-replay`.

```
sift help            # list every command
sift <command> -h    # flags for one command
sift version         # build version
```

---

## Load testing

| I want to… | Run |
|---|---|
| Run a simple load test | `sift run --url https://api.example.com --users 100 --duration 60` |
| Hold a fixed request rate | `sift run --url https://api.example.com --target-rps 1000 --duration 30` |
| Use a load profile | `sift run --url https://api.example.com --profile spike --users 500` |
| Drive it from a scenario file | `sift run --config scenario.yaml` |
| POST a JSON body | `sift run --url https://api.example.com --method POST --data '{"a":1}'` |
| Add a header (repeatable) | `sift run --url … --header "Authorization=Bearer x"` |
| Compare against a baseline report | `sift run --url … --compare reports/prev.json` |

Profiles: `steady`, `soak`, `linear-ramp`, `spike`, `wave`, `constant-rps`, `step` (`--steps 5,10,20,40 --step-duration 10`).
Use `--coordinated-omission` for a more honest latency on paced runs.

## Distributed load test (master + workers)

| I want to… | Run |
|---|---|
| Start a coordinator | `sift-master --url https://api.example.com --users 1000 --duration 60` |
| Attach fixed workers | `sift-master --workers host1:50052,host2:50052 --url …` |
| Start a worker that self-registers | `sift-worker --listen :50052 --master coordinator:50051` |
| Pin worker keys | `sift-master --authorized-keys worker1=<hex>,worker2=<hex>` |
| Expose health/metrics | `--http-addr 0.0.0.0:9090` (master), `--http-addr 0.0.0.0:9091` (worker) |

Workers on loopback/private addresses are refused unless you pass
`--allow-private-workers`. See `docs/DISTRIBUTED.md`.

## Replay real traffic

```
sift-replay --capture traffic.pcap --base-url https://staging.example.com
sift-replay --capture session.har  --assert-status 200 --assert-regex "ok"
```

For external targets, confirm authorization (`--yes` / `SIFT_ACCEPT_TERMS=1`) when prompted. `--allow-original-destinations`
replays to the hosts recorded in the capture (unsafe for untrusted captures).

## Scanning and pentesting

| I want to… | Run |
|---|---|
| Deep TLS/WAF/fingerprint scan | `sift-scan -target example.com --all` |
| Full 1-click pentest | `sift pentest --target https://example.com --depth 2 --yes` |
| Authenticated pentest (form login) | `sift pentest --target … --auth-form https://…/login --auth-user u --auth-pass p --yes` |
| Authenticated pentest (cookie/header) | `sift pentest --target … --auth-header "Authorization: Bearer x" --yes` |
| Discover endpoints first | `sift pentest --target … --crawl --yes` |
| Fuzz HTTP parameters | `sift fuzz --target https://example.com --path /item/{id} --allow example.com` |
| Brute-force paths | `sift dirbust --target https://example.com --allow example.com` |
| Analyse a JWT offline | `sift jwt --token eyJ…` |
| Probe a GraphQL endpoint | `sift graphql --target https://example.com/graphql --allow example.com` |
| Test a WebSocket | `sift websocket --url wss://example.com/socket --allow example.com` |
| Crawl / enumerate subdomains | `sift crawl --target https://example.com` / `sift subdomain --target https://example.com` |
| Port scan / TLS scan | `sift portscan --target example.com` / `sift sslscan --target example.com` |

Shared gate flags on active scanners: `--authorized --policy --audit-log
--notify-webhook --allow --allow-all --dry-run --rate --budget`.
Add `--json` or `--output-json <path>` for machine-readable output.

A pentest needs an authorization entry that **names the host**:
External active targets require explicit operator confirmation (`--yes` / `SIFT_ACCEPT_TERMS=1` or interactive prompt). `*.domain` and CIDR entries scope
load tests and scans but never authorize a pentest.

## Dashboard

```
sift-dashboard                     # live UI on loopback
sift-dashboard --auth-token <tok>   # require a bearer token
```

Flags include `--auth-api-key`, `--auth-oidc`, `--auth-rbac-enabled`,
`--auth-origin` (CSRF), `--allowed-host` (behind a reverse proxy).

## URL safety check

```
sift urlcheck https://suspicious.example
sift urlcheck https://suspicious.example --json
```

String heuristics; by default it also resolves DNS, looks up the domain age (RDAP) and fetches the URL once. `--offline` disables all network access. Exit code `0` = SAFE/CAUTION, `1` = RISKY/INVALID/error.
It is advisory, never a guarantee that a link is safe.

## Digital Twin (capacity simulation)

```
sift simulate fit    --report reports/run.json
sift simulate run    --model reports/twin/twin-model.json --scenario likely --rps 500
sift simulate compare --model reports/twin/twin-model.json
sift simulate validate --model … --report measured.json
sift simulate backtest --model … --samples paired.jsonl
```

Output is a model-based estimate, not a guarantee it won't touch the service.

## Certificates (signed proof of an assessment)

```
sift certificate pentest.json                 # ISSUE from a report
sift certificate pentest.json --v5 --out cert  # v5: signs the display fields
sift certificate pentest.json --v4 --out cert  # v4: the A4 sheet layout
sift certificate cert.json                    # VERIFY (pinned issuer required)
sift certificate cert.pdf                     # VERIFY a PDF
sift certificate cert.json --format pdf --out cert
sift certificate cert.json --allow-unpinned   # legacy opt-out
sift certificate --explain                    # what it proves
sift trust add --key issuer.pub --label "School #12"
```

The first issue creates a sealing key at `~/.Sift/certificate-key.pem`; back it
up to keep the same signer identity.

## One flow (measure, gate, assess, seal, verify)

```
./scripts/one-flow.sh --url http://127.0.0.1:8090/health \
    --p99-ms 2000 --error-pct 5 --yes
```

It chains the existing commands, in order: `run` with the SLA flags (which
seals a bundle), `verify` on that bundle, a depth-limited `pentest`, an
`ss-cert/v5` certificate from its report, and the certificate verification.
It ends with `RESULT: YES/NO`, the certificate file and the exact verify
command. A missed SLA prints `NO` and issues no certificate;
`scripts/one-flow-test.sh` proves both paths.

## Seal / gate a 360° audit report

```
sift audit360 verify report.json --key <hex>
sift audit360 gate   report.json --min-score 80 --max-risk high
```

## Baseline drift gate (CI)

```
sift baseline save   --name golden --report reports/run.json
sift baseline check  --report reports/candidate.json --name golden
sift baseline check  --report … --max-p95-pct 5 --strict
sift baseline list
sift baseline verify --name golden
```

Exit codes: `0` PASS/WARN, `1` FAIL, `2` usage or I/O error.

## Verify an evidence bundle

```
sift verify --bundle bundle.json                 # trust anchor required by default
sift verify --bundle bundle.json --samples samples.jsonl --json
sift verify --bundle bundle.json --expect-key <hex>
sift verify --bundle bundle.json --allow-unpinned   # self-consistency only
```

Exit `0` if valid, `1` otherwise.

## Bug-bounty triage workflow

```
sift bounty package --bundle b.json --samples s.jsonl --report r.md \
    --scope scope.txt --claim claim.json --program "Acme Web" --out ./pkg
sift bounty verify  --package ./pkg/bounty-package.json --dir ./pkg --json
sift bounty triage  --package ./pkg/bounty-package.json --log triage.jsonl \
    --to triaged --actor alice --role triager --reason "confirmed on staging"
sift bounty status  --log triage.jsonl
```

`verify` exit: `0` verified, `1` failed, `2` unverified/incomplete. It proves the
bytes are unchanged, not that the finding is valid.

## Authorization and audit

```
sift authorize add    --pattern example.com --approver qa --ref CHG-1 --until 2027-01-01T00:00:00Z
sift authorize list
sift authorize remove --pattern example.com
sift authorize verify
sift audit show                # show the hash-chained authorization trail
sift audit verify              # verify the trail's integrity
```

Entries live in `~/.Sift/authz.json`; the trail in `~/.Sift/audit.jsonl`.

## Keys and trust

```
sift keygen --out coordinator.pem  # Ed25519 coordinator keypair (PEM)
sift trust add    --key issuer.pub --label "Issuer"
sift trust list
```

## Host observability (opt-in)

```
sift xray capabilities
sift xray collect --allow --interval 2s --duration 30s --out reports/xray.jsonl
sift xray report  --input reports/xray.jsonl --signals signals.json --out reports/xray-report.md
```

`--allow` is required: collection is refused without explicit opt-in. No eBPF,
no cgo, no privileges requested.

## Demo

```
sift demo-store          # launch the bundled VoltStore demo (VeriGate ON)
sift demo-store status
sift demo-store stop
```
