# SIFT — Architecture & Integration Audit

> **Status:** Verified audit (Agent 1, read-only) · 2026-12-08
> **Repo:** `/Users/asadbek/sift` · `main@f737f1d` · `v0.19.0` · Go `1.26.11 darwin/arm64`
> **Module:** `github.com/asadbekabdulboqiyev/sift` (`go.mod:1`)
> **Method:** `go list -json ./...` graph (75 packages), LOC/test census, targeted greps. No code edited in this phase.

## 1. Evidence summary

| Check | Result |
|---|---|
| `go version` | `go1.26.11 darwin/arm64` — matches `go.mod` pin |
| `go list ./... \| wc -l` | **75 packages** (6 cmd + 1 api + 3 examples + 65 internal) |
| `*.go` / `*_test.go` | **801 / 450** (non-test ≈110,616 LOC incl. generated; test ≈123,014 LOC) |
| `go vet ./...` | **exit 0, no output** |
| Zero-test packages | Only 2: `internal/store`, `examples/perfect_demo_site` |
| Sampled tests | `api` flaked once (`connection_error:112`), passed on rerun; `finding` 90.2% cover; `memstore` 100%; `postgres` 19.4% (package-local) |
| `git status` | Clean; root binaries (`sift`, `sift-dashboard`, `*.test`) are untracked local artifacts |

Direct deps (17): chromedp, gopacket, gorilla/websocket, pgx/v5, quic-go, utls, OTel (4), crypto, net, sync, sys, grpc, protobuf, yaml.v3. Indirect: 23.

## 2. Package map (condensed)

| Area | Key packages | Note |
|---|---|---|
| Entry `cmd/sift` | 48 files, 15,949 LOC, 35 internal deps | 30+ commands in one switch (`main.go:76-185`) — **god package W1** |
| Entry others | `sift-scan` (1,334 LOC, 1 file), `sift-dashboard`, `sift-master`, `sift-worker`, `sift-replay` | |
| Load core | `engine` 4,643 LOC·48 tests, `config`, `metrics`, `http3`, `browserload`, `guardproxy`, `fingerprint` | `config.Scenario → engine.Engine → metrics.Telemetry → report.Report` |
| Scanner | `scanner` root 12,144 LOC·27 tests + `owasp/core/crawl/auth/browser/tls/http/waf/security/ai` | Facade `Scan()` (`scanner.go:114`) |
| Pentest/audit | `pentest` = graph types only; `audit360` 4,643 LOC (11 deps); `finding` canonical | Real pentest orchestration in cmd/dashboard — **W6** |
| Trust | `attest` 3,921, `certificate` 4,189, `translog`, `transparency`, `revocation`, `baseline`, `evidence`, `verigate`, `sealqr`, `bounty` | VPMP bundles, RFC6962 log |
| Report | 3,612 LOC | `Build(tel, scenario)` (`report.go:131`) |
| Distributed | `dist/coordinator` 3,808 + `dist/proto` (generated) | Hand-mirrored converters — **W4** |
| Gate/Auth | `authz` (15 importers), `gate`, `adminlock`, `secrets`, `legal` + parallel `rbac/store/oidc` | Three auth stacks — **W5/W8** |
| Presentation | `dashboard` 15,850 LOC, 29 deps, 61 test files | **God package W1**; `Server` (`server.go:57`) |
| Control plane | `store` (0 tests), `memstore`, `postgres`, `tenant`, `rbac`, `oidc`, `auditdb` | **Not wired into any cmd — W8** |
| Analysis/misc | `twin` 3,543, `hostxray`, `replay`, `urlcheck`, `siem`, `honesty`, `shared` | |

Independent verifiers (by design): `web/verifier/vpmp.mjs` (1,586 lines), `verify/standalone/sift_verify.py` (936), `dashboard/verify_page.go`.

## 3. Coupling hotspots

- **Most imported:** `shared` 19 · `authz` 15 · `attest` 12 · `config` 10 · `report` 10 · `scanner/core` 9
- **Most importing:** `cmd/sift` 35 · `dashboard` 29 · `sift-master` 14 · `scanner` 14 · `audit360` 11
- No import cycles (`go vet` clean), but layering inversions exist:
  - `shared` (leaf-intended, `shared/scan_findings.go:1-10`) imports `scanner/core` (`:10`); chain `scanner → report → shared → scanner/core`
  - `dashboard/server.go:77-86` comment admits cycle-avoidance hacks
  - `browserload → twin` + `→ scanner/browser` (load tool coupled to twin model type)
  - `audit360` is a second orchestrator over `engine`+`scanner`
  - Healthy leaves: `authz`, `finding`, `metrics`, `translog`, `fingerprint`, `version`, `honesty`

## 4. Top weaknesses W1–W10

| # | Weakness | Severity | Evidence |
|---|---|---|---|
| W1 | God packages `cmd/sift` + `dashboard` | P1 | 15,949 LOC/35 deps; 15,850 LOC/29 deps |
| W2 | 10 parallel Finding types, canonical half-adopted | P1 | `finding.Finding` vs certificate/audit360/pentest/report/scanner/dashboard variants; only cert+audit360 adapt |
| W3 | Public `api` leaks `internal/` types (`api/load.go:35,48`) — unusable externally | P0-docs/API | External module cannot import `internal/config|report` |
| W4 | Proto hand-mirror, silent field drop (Step lacks think_time/retries/etc) | P0 | `convert.go:269,328,147,187`; `config/scenario.go:144-157` |
| W5 | `shared` inversion + 3 auth stacks (authz/rbac+store/oidc) | P1 | `shared/scan_findings.go:10` |
| W6 | Pentest orchestration duplicated ≥3×, no service boundary | P1 | `cmd_pentest*.go` ~3,262 LOC + `dashboard/pentest*.go` + `audit360/orchestrator.go:1,240` |
| W7 | Canonical-JSON/Merkle re-implemented per package | P1 | attest/translog/bounty/baseline/certificate/urlcheck each own impl |
| W8 | Enterprise control plane unwired; `store` 0 tests | P2 | No cmd wires `store.Store`; postgres 19.4% cover |
| W9 | Sibling-binary dispatch fragile (`runSubCommand`, `go run` fallback) | P2 | `cmd/sift/main.go:81-94`; README admits install caveat |
| W10 | README drift: 67× `Sift v0.19.0` find-replace corruption; stale COVERAGE.md | P2 | `README.md:91-97,301-314,...`; `docs/COVERAGE.md:14` |

## 5. Backward-compat risks

- Signed artifacts: any canonicalization change invalidates issued VPMP/certs → golden vectors required before touching W7.
- Scenario/report JSON: stable tags (`config/scenario.go:53-169`) — additive-only changes.
- Proto: additive fields only (attestation fields 4–6 are the correct pattern).
- `api` fix (W3) is breaking but current form is already unusable externally → safe fix.
- `store` interfaces: add conformance tests before adding methods.

## 6. Phased plan

**P0 (freeze, no behaviour change):** golden-vector rig per canonicalizer; proto round-trip completeness test (fail on dropped fields); fix `api` type leak; CI import-DAG ratchet; README repair + COVERAGE regen; `.gitignore` lowercase binaries.

**P1 (extract):** `internal/contracts` (Scenario/Report/Finding single definition); `internal/trustkernel` (one canonical-JSON + Merkle core); `app` services (Run/Scan/Pentest/Audit360 single orchestration); Finding adapters phase 1.

**P2 (split):** `cmd/sift` → thin main + `internal/cli/<group>`; `scanner` root split; control-plane decision (wire it or mark experimental); rename `internal/pentest` → `attackgraph`.

## 7. Verdict

Leaf-level healthy (clean vet, acyclic, 450 tests, strong engine/attest coverage). Top-heavy: two god packages, three auth stacks, ten Finding types, hand-mirrored wire protocol. P0 contract-freezing first; P1 `contracts`+`trustkernel`+`app` is highest leverage.

## Resolution update — Phase C P0 partial (2026-12-08, verified)

- **W4 fixed:** proto `Step` gained `grpc_stream`, `think_time`, `skip_on_error`, `on_error`, `retries`, `retry_backoff`, `stop_on_status`, `condition`, nested `steps` (additive fields 14–22, regenerated with pinned toolchain, regen idempotent). Converters refactored to recursive `stepToProto`/`stepFromProto`. Ratchet: `TestScenarioWireCompleteness` (reflection over serialized `config.Step` fields ↔ proto names, both directions) + full-population round-trip test.
- **W3 fixed:** `api` now defines its own `SLA`/`SLAResult`; additionally wired `Config.SLA` into the scenario (it was previously dropped). `TestRunSLA` covers pass/fail gates.
- Still open: W1/W2/W5/W6/W8/W9 (god packages, Finding types, auth stacks, pentest orchestration, control plane, sibling dispatch).

## Resolution update — Phase C P1 partial (2026-12-08, verified)

- **W7 trustkernel:** new leaf package `internal/trustkernel` owns the canonical-JSON encoding and RFC6962 Merkle primitives. Migrated behind unchanged goldens: `bounty.canonicalizeJSON` (delegate, error prefix preserved) and `translog` leaf/node/root/empty-root (type alias `Hash = trustkernel.Hash`, proof logic untouched). All golden/RFC6962 vector tests pass byte-identical. Certificate/baseline/urlcheck keep struct-marshal canonicalization (different mechanisms; golden-pinned) — a future migration must beat those pins deliberately.
- **W2 adapters phase 1:** `scanner/core.Vuln`, `report.PentestFinding`, `pentest.Finding` gained one-way `Canonical()` adapters to `finding.Finding` (mirroring existing certificate/audit360 adapters), with dropped-field semantics documented per type and unit tests. Reverse adapters and caller migration are later phases.
- **W2 phase 2 (caller adoption):** `scanner.Vulnerability` (the rich scanner type) gained `Canonical()`; dashboard `pentestToVuln` and CLI `pentestVulnsFromScanner` now build carried fields from it (dashboard/CLI-only fields stay on the original value; confidence still lifted from the Evidence prefix, Description keeps its historical source). Suites pass unchanged.

## Resolution update — W6 app service slice 1 (2026-12-08, verified)

New `internal/app.RunFamilies` owns passive+intrusive scanner execution
(construction, ordering, optional verifier annotation, error points).
Both dashboard copies (pentest handler with live events+verifier, OWASP
handler without) now call it; presentation stays in callbacks. Behavior
preserved exactly — full dashboard suite passes unchanged. Slice 2: the
CLI pentest `extraProbes` loop (third copy) migrated onto the same
service (progress counts via OnPassiveDone/OnIntrusiveDone); full
cmd/sift suite passes. audit360's lightweight stage intentionally does
not use families (OWASP-checker-based, intrusive off by design).
Remaining W6/W1 work: unifying the CLI pentest command tree and deep-scan
path onto app services, then god-package splits (cmd/sift thin CLI,
dashboard handlers-only). Slice 3: `app.NewBoundOWASPChecker` now owns
checker-to-guard wiring for dashboard (both handlers, via the retained
`newBoundOWASPChecker` name) and audit360's lightweight OWASP stage —
previously three hand-wired copies, one of which (audit360) bound the raw
control func instead of the guard's. Behavior preserved (dashboard +
audit360 suites pass).

## Resolution update — W6 slice 4 (2026-12-08, verified)

`shared.ParseOWASPSeverity` is now the single definition for splitting
`[severity] title` checker findings (dashboard pentest converter and
audit360 lightweight stage delegate to it). Deliberately NOT unified:
the OWASP view scores over tested categories only
(`(100*passed + tested/2)/tested`, counts reported alongside), while the
pentest view scores coverage-share over all ten (untested = 0 share).
Both semantics are documented at their sites; converging them is a
product decision, not a refactor.

## Resolution update — Phase C P0 cont. (2026-12-08, verified)

- **W10 fixed (README):** all 67 `Sift v0.19.0` injections removed (pattern `Sift v0.19.0\n\nSift<rest>` → `<rest>`), title version restored, CLI invocations lowercased to `sift …`, binary list distinction (capital canonical vs lowercase aliases) preserved. Verified by grep (1 legit title hit remains).
- **W7 golden rig completed:** `attest` already had frozen canonical/digest goldens; added pins for certificate v1 (`canonical`), v2 (`canonicalV2`/`SignedPayload`), baseline envelope, bounty canonical JSON, and urlcheck verdict bytes. Any future encoding drift fails CI before it invalidates issued artifacts. (Canonicalizer *implementation* deduplication into trustkernel remains Phase C P1.)
- **Import-DAG ratchet:** `internal/archguard` pins all 222 internal import edges (`testdata/import-edges.txt`); new/removed edges fail tests until deliberately regenerated. Negative-tested both directions.
- **P2-F closed:** RFC6962 leaf/root/inclusion vectors from an independent python-hashlib oracle now pin `translog` (see EVIDENCE_VERIFICATION).
