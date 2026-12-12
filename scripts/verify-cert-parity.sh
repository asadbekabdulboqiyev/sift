#!/usr/bin/env bash
#
# verify-cert-parity.sh — prove that the JavaScript certificate verifier and the
# Go verifier agree, byte for byte and case by case.
#
# The Go side is the reference (internal/certificate); the JavaScript side is
# web/trust-portal/certificate.mjs, an independent re-implementation of the
# ss-cert/v2/v3 signed payload and verification rules. This script:
#
#   1. compares the canonical signed payload of a real certificate: Go's
#      SignedPayload hex must equal the JS one exactly;
#   2. compares the verdicts of `cert-tools.go verify` and
#      `cert-verify-cli.mjs` on a genuine certificate and five tampered ones
#      (signature, signed risk score, envelope validity, document body, seal);
#   3. asserts the expected verdict for each file, so two verifiers that both
#      wrongly accept everything cannot pass;
#   4. records one known divergence: a certificate whose findings were
#      reordered has the same signed payload, but Go re-renders the page and
#      rejects it, while JS does not port the HTML renderer. It is asserted (Go
#      FAIL, JS PASS, payload equal) so it cannot silently grow.
#
# Usage:  bash scripts/verify-cert-parity.sh
# Exit:   0 when every case agrees, 1 otherwise.

set -uo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"

command -v node >/dev/null 2>&1 || { echo "verify-cert-parity: node is required" >&2; exit 1; }
command -v go >/dev/null 2>&1 || { echo "verify-cert-parity: go is required" >&2; exit 1; }

fixtures=web/trust-portal/sample/certificates
tool=web/trust-portal/cert-tools.go
cli=web/trust-portal/cert-verify-cli.mjs
work=$(mktemp -d "${TMPDIR:-/tmp}/cert-parity.XXXXXX")
trap 'rm -rf "$work"' EXIT

files=("$fixtures/genuine.json")
for f in "$fixtures"/tampered-*.json; do files+=("$f"); done

failed=0
ok() { echo "  ok   $*"; }
bad() { echo "  DIFF $*"; failed=$((failed + 1)); }

# 1. Byte parity of the canonical signed payload.
go_payload=$(go run "$tool" payload "$fixtures/genuine.json" 2>/dev/null)
js_payload=$(node "$cli" --payload "$fixtures/genuine.json" 2>/dev/null)
if [[ -n "$go_payload" && "$go_payload" == "$js_payload" ]]; then
  ok "canonical signed payload: $(( ${#go_payload} / 2 )) bytes, Go == JS"
else
  bad "canonical signed payload differs (go ${#go_payload} hex chars, js ${#js_payload})"
fi

# 2. Verdict parity on the genuine and tampered certificates.
go run "$tool" verify "${files[@]}" >"$work/go.txt" 2>"$work/go.err"
node "$cli" "${files[@]}" >"$work/js.txt" 2>"$work/js.err"
if diff -u "$work/go.txt" "$work/js.txt" >"$work/diff.txt"; then
  ok "verdicts agree on $(wc -l < "$work/go.txt" | tr -d ' ') certificates"
else
  bad "verdicts differ:"
  sed 's/^/       /' "$work/diff.txt"
fi

# 3. The expected verdicts. A pair of verifiers that accepted everything (or
#    rejected everything) would agree with each other and still be wrong.
expect() {
  local file="$1" want="$2" got
  got=$(grep "^${file} " "$work/go.txt" | awk '{print $2}')
  if [[ "$got" == "$want" ]]; then ok "${file}: ${want}"; else bad "${file}: want ${want}, got ${got:-nothing}"; fi
}
expect genuine.json PASS
for f in "$fixtures"/tampered-*.json; do expect "$(basename "$f")" FAIL; done

# 4. The attached revocation statement: same status from both sides.
go_revoked=$(go run "$tool" revocation "$fixtures/revoked.json" 2>/dev/null)
js_revoked=$(node "$cli" --revocation "$fixtures/revoked.json" 2>/dev/null)
if [[ "$go_revoked" == "$js_revoked" && "$go_revoked" == "revoked.json REVOKED" ]]; then
  ok "revoked.json: both verifiers say REVOKED"
else
  bad "revocation differs: go='$go_revoked' js='$js_revoked'"
fi
go_none=$(go run "$tool" revocation "$fixtures/genuine.json" 2>/dev/null)
js_none=$(node "$cli" --revocation "$fixtures/genuine.json" 2>/dev/null)
if [[ "$go_none" == "$js_none" && "$go_none" == "genuine.json NONE" ]]; then
  ok "genuine.json: no revocation attached"
else
  bad "revocation presence differs: go='$go_none' js='$js_none'"
fi

# 4b. Issuer statement: same validity and key-window decisions at two instants.
for at in 2026-04-01T00:00:00Z 2026-06-01T00:00:00Z; do
  go_i=$(go run "$tool" issuer "$fixtures/issuer.json" "$at" 2>/dev/null)
  js_i=$(node "$cli" --issuer "$fixtures/issuer.json" "$at" 2>/dev/null)
  if [[ "$go_i" == "$js_i" && "$go_i" == *" VALID signer=true "* ]]; then
    ok "issuer.json @ $at: $go_i"
  else
    bad "issuer differs at $at: go='$go_i' js='$js_i'"
  fi
done

# 4c. Issuer chains: append-only consistency, and a truncated chain refused.
for f in issuer-chain.json issuer-chain-broken.json; do
  want=VALID
  [[ "$f" == *broken* ]] && want=INVALID
  go_c=$(go run "$tool" chain "$fixtures/$f" 2>/dev/null)
  js_c=$(node "$cli" --chain "$fixtures/$f" 2>/dev/null)
  if [[ "$go_c" == "$js_c" && "$go_c" == "$f $want" ]]; then
    ok "$f: both verifiers say $want"
  else
    bad "chain differs: go='$go_c' js='$js_c' (want $want)"
  fi
done

# 4. Known divergence, asserted: reordered findings sign the same bytes, but the
#    stored page no longer equals a fresh rendering, which Go checks and JS
#    cannot (the HTML renderer is not ported).
reordered_payload=$(node "$cli" --payload "$fixtures/reordered.json" 2>/dev/null)
reordered_go=$(go run "$tool" verify "$fixtures/reordered.json" 2>/dev/null | awk '{print $2}')
reordered_js=$(node "$cli" "$fixtures/reordered.json" 2>/dev/null | awk '{print $2}')
if [[ "$reordered_payload" == "$js_payload" && "$reordered_go" == FAIL && "$reordered_js" == PASS ]]; then
  ok "reordered findings: same payload, Go FAIL (page re-render) / JS PASS (renderer not ported)"
else
  bad "reordered findings changed behaviour: payload_equal=$([[ "$reordered_payload" == "$js_payload" ]] && echo yes || echo no) go=$reordered_go js=$reordered_js"
fi

if [[ "$failed" -ne 0 ]]; then
  echo "verify-cert-parity: FAILED ($failed case(s))"
  exit 1
fi
echo "verify-cert-parity: OK — the Go and JavaScript certificate verifiers agree,"
echo "                    and the one unported check is asserted, not hidden."
