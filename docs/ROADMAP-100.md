# Roadmap to a 100-point posture

Current honest score: **84/100**. The 16 missing points come from four
buckets: real-Linux runtime proof, external validation, unfinished wiring and
formal compliance evidence. Every item below is one atomic commit (or one
external engagement) with its acceptance criterion.

## Stream 1 - eBPF proven on a real Linux kernel (+3)

- [x] **1.1** `docs/EBPF-TESTBED.md`: the exact Lima and privileged-Docker
      commands, kernel versions and expected output.
- [x] **1.2** Run `scripts/verify-ebpf-linux.sh` on Ubuntu 22.04/24.04; fix
      every verifier rejection it reports (object, loader or C).
      *Accept:* the harness prints `HARNESS-RESULT` with `verifier_errors: 0`,
      `xdp_blocked_drop: true`, `xdp_fresh_pass: true`.
      Done 2026-12-22 on the GitHub-hosted `ubuntu-latest` runner: the run
      found that the XDP blocklist key was compared in the wrong byte order
      (`ip->saddr` is little-endian on every deployed architecture, the
      userspace key is big-endian), so a pinned block never matched. Fixed in
      `xdp_shield.c` with `NTOHL`/`NTOHS`; the harness then reported
      `verifier_errors: 0`, `xdp_blocked_drop: true`, `xdp_fresh_pass: true`.
- [x] **1.3** Commit the produced `ebpf-verification-proof.json` under
      `docs/proofs/`. *Accept:* the JSON says `verified: true`.
      Done: `docs/proofs/ebpf-verification-proof.json` (kernel
      7.0.0-1024-azure, x86_64, `verified: true`).
- [x] **1.4** CI job on a privileged Linux runner that re-runs 1.2.
      Done: `.github/workflows/ebpf-verify.yml` (on demand and weekly).

## Stream 2 - External security validation (+4)

- [x] **2.1** Run the Trail of Bits semgrep ruleset (`tob-semgrep`) and triage
      every finding into `docs/SECURITY-AUDIT.md`.
- [x] **2.2** Run CodeQL (Go) and triage likewise. Done 2026-12-22 with
      CodeQL 2.27.7 + `codeql/go-queries` 1.6.16, `security-and-quality`
      (57 findings, all triaged in `docs/SECURITY-AUDIT.md`; the CI workflow
      at `.github/workflows/codeql.yml` runs it when the repository is public).
- [x] **2.3** Crypto review checklist: canonical encodings, constant-time
      comparisons, Merkle domain separation, proof depth bounds, key handling.
- [x] **2.4** Update `THREAT_MODEL.md` with what the audit changed.
- [ ] **2.5** Engage an independent auditor for the ss-cert/v7 and fastclient
      crypto (external, out of repo). *Accept:* a signed report in `docs/`.

## Stream 3 - Finish the wiring (+4)

- [x] **3.1** `sift audit --compliance-profile pci-dss|dora|iso27001|owasp-api-top10|swift-csp`: map scanner
      findings to control ids and render the matrix (v6 `ControlStatus` is the
      existing model). *Accept:* one test per framework with a known finding
      -> control id.
- [x] **3.2** Dashboard support drawer end-to-end: authenticated route test,
      bundle download, watchdog events. *Accept:* a test that drives the three
      handlers through the real auth middleware.
- [x] **3.3** Autopilot virtual patch from shield forensic receipts (they carry
      the client IP) instead of requiring the attacker address on the finding.
- [x] **3.4** License enforcement in the dashboard API for Enterprise routes.
- [x] **3.5** Remove the global gitleaks allowlist from `.gitleaks.toml` by
      generating the fake fixtures at test time instead of committing them.

## Stream 4 - Formal compliance evidence (+3)

- [x] **4.1** `docs/PCI-DSS-4.0-MAPPING.md`: every applicable requirement ->
      implemented control -> the test that proves it. Generated from
      `internal/compliance` by `scripts/compliance-docs-tool.go`; a drift test
      (`TestMappingDocsAreCurrent`) fails when the code and the document
      disagree.
- [x] **4.2** (moved to commercial AEGIS offering)
      three columns (same generator and drift test).
- [x] **4.3** Machine-checked evidence index (test name -> control) emitted by
      `Sift certificate --v6` so a regulator sees only what ran. The signed v6
      matrix carries per-control status + evidence (matched findings, stages
      that ran or did not), the mapping docs carry the test -> control half,
      and `--evidence-index <path>` writes both from the certificate in one
      index (`sift-evidence-index/v1`, tested by `TestCertificateCLIEvidenceIndex`).

## Stream 5 - Product hardening (+2)

- [x] **5.1** Go coverage ratchet with per-package thresholds (the JS ratchet
      already exists).
- [x] **5.2** Flaky-test policy and a quarantine list checked by CI
      (`docs/FLAKY-TESTS.md`, `test-quarantine.txt`,
      `scripts/check-quarantine.sh` in `make verify`).
- [x] **5.3** SBOM (CycloneDX) + signed release artifacts attached to tags.
      Every release attaches signed SBOMs (SPDX per archive, CycloneDX for the
      source archive), cosign signatures and provenance attestations;
      `scripts/release-local.sh` emits and signs CycloneDX per archive too.

## Stream 6 - Runtime validation (+1)

- [x] **6.1** A long soak (1h+) with memory/goroutine profiles committed to
      `docs/BENCHMARKS.md`. Done 2026-12-22: one hour at 200 users, 441.4M
      requests, 0 errors, flat RSS and a 9.2 MB live heap; the profiles and
      summaries are under `docs/proofs/soak-20261222/` and the numbers are in
      `docs/BENCHMARKS.md`.
- [x] **6.2** Cross-platform CI matrix: linux, darwin and windows builds.

## Order

1 -> 3.5 -> 2.1/2.3 -> 4.1/4.2 -> 5 -> 6 -> external audit (2.5) last, when the
tree is final. Each commit keeps all eight gates green.
