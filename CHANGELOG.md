# Changelog

## [1.0.2] - 2026-12-28

### Added
- `sift demo`: zero-internet offline demo (ephemeral local target, 3s load, security checks, remediation snippets, sealed ss-cert).

### Fixed
- `sift init` / OpenAPI import: graceful handling for malformed/empty specs and oversized endpoint sets (>500) with clear errors (no panics).
- macOS install UX: Gatekeeper quarantine note for downloaded binaries.

## [1.0.1] - 2026-12-28

### Fixed
- Dashboard UI: removed dead admin bypass API calls and added clear disabled-state messaging.
- Verify page: added URL-verdict compatibility endpoints (explicit non-500 JSON responses).
- CLI: added `sift serve` alias for dashboard command.

## [1.0.0] - 2026-12-28

### Added
- `sift init` for zero-config scenario generation (OpenAPI/Swagger and project auto-detection).
- `sift diff` for cryptographic certificate regression deltas (assurance/risk/findings/performance).
- Actionable remediation snippets in scan/run outputs (terminal/JSON/SARIF paths).
- Ready-to-run presets in `examples/presets/` (API baseline, auth/JWT hardening, fintech idempotency).
- `sift doctor` PATH/binary conflict warning.

### Improved
- Developer-first README and onboarding flow (`sift init` -> `sift run`).
- `sift verify` output separates signature validity from issuer trust status.
- Lint/test hygiene for CLI packages and preset validation coverage.
