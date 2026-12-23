#!/usr/bin/env bash
#
# verify-cert-parity.sh — prove that the JavaScript and Python certificate
# verifiers and the Go verifier agree, byte for byte and case by case.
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
#   4. checks the reordered-findings case: the signed payload is unchanged,
#      but the stored page no longer matches a fresh rendering. Both Go and JS
#      port the HTML renderer and must reject it (payload equal, both FAIL).
#
# Usage:  bash scripts/verify-cert-parity.sh
# Exit:   0 when every case agrees, 1 otherwise.

set -uo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root" || exit 1

command -v node >/dev/null 2>&1 || { echo "verify-cert-parity: node is required" >&2; exit 1; }
command -v go >/dev/null 2>&1 || { echo "verify-cert-parity: go is required" >&2; exit 1; }

fixtures=web/trust-portal/sample/certificates
tool=web/trust-portal/cert-tools.go
cli=web/trust-portal/cert-verify-cli.mjs
work=$(mktemp -d "${TMPDIR:-/tmp}/cert-parity.XXXXXX")
trap 'rm -rf "$work"' EXIT

files=("$fixtures/genuine.json" "$fixtures/v4.json" "$fixtures/v5.json")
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
expect v4.json PASS
expect v5.json PASS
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

# 4d. Trust policy: Trusted, PinTrust, rollback refusal, and LookupAt windows.
for pin in "auto -" "- auto" "ffff -" "- ffff" "- -"; do
  read -r d k <<< "$pin"
  go_t=$(go run "$tool" trust "$fixtures/issuer-chain.json" "$d" "$k" 2026-05-15T00:00:00Z 2>/dev/null)
  js_t=$(node "$cli" --trust "$fixtures/issuer-chain.json" "$d" "$k" 2026-05-15T00:00:00Z 2>/dev/null)
  if [[ -n "$go_t" && "$go_t" == "$js_t" ]]; then
    ok "trust [$pin]: $go_t"
  else
    bad "trust differs [$pin]: go='$go_t' js='$js_t'"
  fi
done

# A superseded key is usable strictly before its retirement second.
for at in 2026-05-31T23:59:59Z 2026-06-01T00:00:00Z 2026-06-01T00:00:00.5Z; do
  go_t=$(go run "$tool" trust "$fixtures/issuer-chain.json" - - "$at" 2>/dev/null)
  js_t=$(node "$cli" --trust "$fixtures/issuer-chain.json" - - "$at" 2>/dev/null)
  if [[ -n "$go_t" && "$go_t" == "$js_t" ]]; then
    ok "trust window @ $at: ${go_t##*prefixlookup}"
  else
    bad "trust window differs @ $at: go='$go_t' js='$js_t'"
  fi
done

# A compromised key can be listed (and even pinned by identity) but LookupAt
# never accepts it.
go_t=$(go run "$tool" trust "$fixtures/issuer.json" - compromised 2026-05-15T00:00:00Z 2>/dev/null)
js_t=$(node "$cli" --trust "$fixtures/issuer.json" - compromised 2026-05-15T00:00:00Z 2>/dev/null)
if [[ -n "$go_t" && "$go_t" == "$js_t" ]]; then
  ok "compromised key: $go_t"
else
  bad "compromised key differs: go='$go_t' js='$js_t'"
fi

# 4e. Transparency-log bundles: the genuine proof verifies, every tampered copy
# fails, and the two implementations agree on each.
for f in translog-issuer translog-revocation translog-wrong-leaf translog-wrong-root \
         translog-truncated translog-bad-head translog-bad-witness \
         translog-issuer-wrong-kind translog-revocation-wrong-id; do
  want=true
  case "$f" in
    *wrong*|*truncated*|*bad*) want=false ;;
  esac
  go_l=$(go run "$tool" translog "$fixtures/$f.json" 2>/dev/null)
  js_l=$(node "$cli" --translog "$fixtures/$f.json" 2>/dev/null)
  if [[ "$go_l" == "$js_l" && "$go_l" == "logged=$want"* ]]; then
    ok "$f: $go_l"
  else
    bad "$f differs: go='$go_l' js='$js_l' (want logged=$want)"
  fi
done

for f in translog-consistency translog-consistency-bad; do
  want=true
  [[ "$f" == *bad* ]] && want=false
  go_c=$(go run "$tool" consistency "$fixtures/$f.json" 2>/dev/null)
  js_c=$(node "$cli" --consistency "$fixtures/$f.json" 2>/dev/null)
  if [[ "$go_c" == "$js_c" && "$go_c" == "consistency=$want" ]]; then
    ok "$f: $go_c"
  else
    bad "$f differs: go='$go_c' js='$js_c' (want consistency=$want)"
  fi
done

# 4. Reordered findings sign the same bytes, but the stored page lists findings
#    in a different order than the signed assessment. Both verifiers re-render
#    the page and must reject it.
reordered_payload=$(node "$cli" --payload "$fixtures/reordered.json" 2>/dev/null)
reordered_go=$(go run "$tool" verify "$fixtures/reordered.json" 2>/dev/null | awk '{print $2}')
reordered_js=$(node "$cli" "$fixtures/reordered.json" 2>/dev/null | awk '{print $2}')
if [[ "$reordered_payload" == "$js_payload" && "$reordered_go" == FAIL && "$reordered_js" == FAIL ]]; then
  ok "reordered findings: same payload, both verifiers FAIL (page re-render)"
else
  bad "reordered findings changed behaviour: payload_equal=$([[ "$reordered_payload" == "$js_payload" ]] && echo yes || echo no) go=$reordered_go js=$reordered_js"
fi

# 5. Differential fuzz of the HTML renderer: random assessments must render
#    byte-identically in Go and JS. One fixture only proves one document.
if node scripts/fuzz-cert-render.mjs 120 42 >"$work/fuzz.txt" 2>&1; then
  ok "$(tail -n 1 "$work/fuzz.txt")"
else
  bad "HTML renderer fuzz differs: $(tail -n 1 "$work/fuzz.txt")"
  sed 's/^/       /' "$work/fuzz.txt" | head -n 12
fi

# 6. Institutional-scale stress: 150+ findings, long Unicode/URL strings,
#    expired/future validity windows, a rotated-key chain and one certificate
#    whose Merkle root does not reproduce its evidence. Go and JS must agree
#    case by case.
expect_stress() {
  local file="$1" want="$2" got
  got=$(grep "^${file} " "$work/go-stress.txt" | awk '{print $2}')
  if [[ "$got" == "$want" ]]; then ok "stress ${file}: ${want}"; else bad "stress ${file}: want ${want}, got ${got:-nothing}"; fi
}
stress_dir="$work/stress"
if go run "$tool" stress "$stress_dir" >/dev/null 2>&1 && [[ -d "$stress_dir" ]]; then
  go run "$tool" verify "$stress_dir"/*.json >"$work/go-stress.txt" 2>"$work/go-stress.err"
  node "$cli" "$stress_dir"/*.json >"$work/js-stress.txt" 2>"$work/js-stress.err"
  grep -E '^stress-[A-Za-z0-9.-]+\.json (PASS|FAIL)$' "$work/js-stress.txt" >"$work/js-stress-v.txt" || true
  if diff -u "$work/go-stress.txt" "$work/js-stress-v.txt" >"$work/stress-diff.txt"; then
    ok "stress: Go and JS agree on $(wc -l < "$work/go-stress.txt" | tr -d ' ') institutional-scale certificates"
  else
    bad "stress verdicts differ:"
    sed 's/^/       /' "$work/stress-diff.txt"
  fi
  expect_stress stress-001.json PASS
  expect_stress stress-002.json PASS
  expect_stress stress-003.json PASS
  expect_stress stress-004.json FAIL
  expect_stress stress-005-cosigned.json PASS
  expect_stress stress-006-cosigned-tampered.json FAIL
else
  bad "stress fixture generation failed"
fi

# 6a. Revocation status list (CRL): the Go and JS verifiers must agree on
#     REVOKED and ACTIVE for a signed list, and on a non-matching issuer.
if [[ -f "$stress_dir/stress-001.json" ]]; then
  go run "$tool" crl "$stress_dir/stress-001.json" "$work/crl-revoked.json" revoked >/dev/null 2>&1
  go run "$tool" crl "$stress_dir/stress-001.json" "$work/crl-active.json" active >/dev/null 2>&1
  for crl in crl-revoked crl-active; do
    go_s=$(go run "$tool" status "$stress_dir/stress-001.json" "$work/$crl.json" 2>/dev/null)
    js_s=$(node "$cli" --status-list "$stress_dir/stress-001.json" "$work/$crl.json" 2>/dev/null)
    if [[ -n "$go_s" && "$go_s" == "$js_s" ]]; then
      ok "status list $crl: ${go_s#* }"
    else
      bad "status list $crl differs: go='$go_s' js='$js_s'"
    fi
  done
  # A tampered list is refused by both.
  python3 - "$work/crl-revoked.json" <<'PY'
import json, sys
p = sys.argv[1]
d = json.load(open(p))
d["revoked"] = list(reversed(d["revoked"])) if len(d["revoked"]) > 1 else ["ss-cert-injected"]
json.dump(d, open(p.replace(".json", "-tampered.json"), "w"))
PY
  go_s=$(go run "$tool" status "$stress_dir/stress-001.json" "$work/crl-revoked-tampered.json" 2>/dev/null)
  js_s=$(node "$cli" --status-list "$stress_dir/stress-001.json" "$work/crl-revoked-tampered.json" 2>/dev/null)
  # Both must refuse; the exact error wording may differ per implementation.
  if [[ "$go_s" == *" ERROR "* && "$js_s" == *" ERROR "* ]]; then
    ok "tampered status list: both verifiers refuse"
  else
    bad "tampered status list differs: go='$go_s' js='$js_s'"
  fi
fi

# 6b. Three-way parity: the Python standalone verifier must reach the same
#     verdict as Go and JS on every stress certificate (expired windows are
#     non-failing in all three, exactly like the Go verifier).
if command -v python3 >/dev/null 2>&1 && [[ -f "$stress_dir/stress-001.json" ]]; then
  for f in "$stress_dir"/*.json; do
    cert=$(basename "$f")
    want=$(grep "^${cert} " "$work/go-stress.txt" | awk '{print $2}')
    python3 verify/standalone/sift_verify.py --certificate "$f" >/dev/null 2>&1
    py_code=$?
    got=PASS
    [[ "$py_code" -ne 0 ]] && got=FAIL
    if [[ -n "$want" && "$got" == "$want" ]]; then
      ok "python ${cert}: ${got} (3-way parity)"
    else
      bad "python ${cert}: want ${want:-?}, got ${got} (exit $py_code)"
    fi
  done
fi

# 7. ss-cert/v7 selective disclosure: the Go producer, the Python standalone
#    verifier and the JavaScript verifier must agree on a genuine proof and on
#    every tampered variant. The blinded finding must never appear in the proof.
v7="$work/v7"
mkdir -p "$v7"
cat >"$v7/claims.json" <<'JSON'
{"claims":[
  {"name":"grade","value":"A"},
  {"name":"sla:p99_ms","value":"184"},
  {"name":"sla:max_safe_rps","value":"450"},
  {"name":"compliance:cbu-uz:CBU-1","value":"PASS"},
  {"name":"compliance:pci-dss:6.2.4","value":"FAIL"},
  {"name":"finding:high:sqli","value":"https://bank.uz/api/transfer?q=1 OR 1=1 -- stack db.Query"}
]}
JSON
if go build -o "$v7/sift" ./cmd/sift 2>"$v7/build.err" &&
   SIFT_HOME="$v7/home" "$v7/sift" certificate redact --in "$v7/claims.json" \
     --disclose grade,sla,compliance --out "$v7/proof.json" --key "$v7/key.pem" \
     --created-at 2026-12-21T00:00:00Z >/dev/null 2>"$v7/redact.err"; then
  ok "v7: Go produced a signed selective-disclosure proof"
  if grep -Eq 'bank\.uz|db\.Query' "$v7/proof.json"; then
    bad "v7: a blinded claim leaked into the proof"
  else
    ok "v7: blinded claims (endpoint, stack trace) are absent from the proof"
  fi
  python3 - "$v7/proof.json" "$v7" <<'PY'
import json, sys
src, outdir = sys.argv[1], sys.argv[2]
b = json.load(open(src))
def dump(name, obj):
    with open(f"{outdir}/{name}.json", "w") as fh:
        json.dump(obj, fh)
dump("proof", b)
t = json.loads(json.dumps(b)); t["root"] = "ab" * 32; dump("tampered-root", t)
t = json.loads(json.dumps(b)); t["grade"] = "F"; dump("tampered-grade", t)
t = json.loads(json.dumps(b)); t["signature"] = "0" * 128; dump("tampered-signature", t)
t = json.loads(json.dumps(b)); t["disclosed"][1]["value"] = "999"; dump("tampered-claim", t)
t = json.loads(json.dumps(b)); t["disclosed"][1]["proof"] = t["disclosed"][1]["proof"][1:]; dump("tampered-proof", t)
t = json.loads(json.dumps(b)); t["extra"] = 1.5; dump("tampered-float", t)
PY
  for f in "$v7"/proof.json "$v7"/tampered-*.json; do
    name=$(basename "$f")
    want=PASS
    [[ "$name" == tampered-* ]] && want=FAIL
    go_verdict=FAIL
    SIFT_HOME="$v7/home" "$v7/sift" certificate "$f" --allow-unpinned >/dev/null 2>&1 && go_verdict=PASS
    py_verdict=FAIL
    python3 verify/standalone/sift_verify.py --redacted "$f" >/dev/null 2>&1 && py_verdict=PASS
    js_verdict=FAIL
    node web/verifier/verify-cli.mjs --redacted "$f" >/dev/null 2>&1 && js_verdict=PASS
    if [[ "$go_verdict" == "$want" && "$py_verdict" == "$want" && "$js_verdict" == "$want" ]]; then
      ok "v7 ${name}: Go=Python=JS=${want}"
    else
      bad "v7 ${name}: want ${want}, go ${go_verdict}, python ${py_verdict}, js ${js_verdict}"
    fi
  done
else
  bad "v7 fixture generation failed: $(tail -n 1 "$v7/build.err" "$v7/redact.err" 2>/dev/null | tr '\n' ' ')"
fi

if [[ "$failed" -ne 0 ]]; then
  echo "verify-cert-parity: FAILED ($failed case(s))"
  exit 1
fi
echo "verify-cert-parity: OK — the Go, JavaScript and Python verifiers agree"
echo "                    on every case, including the HTML renderer."
