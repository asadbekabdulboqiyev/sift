# Sift Demo Runbook (Simple)

## Goal
Show Sift in a clear order:
1. Suspicious link check (normal user value)
2. Website audit/load evidence (owner value)
3. Signed verification (trust)
4. Tamper detection (proof)

## Before demo (2 minutes)
Run:

```bash
cd /Users/asadbek/sift
./scripts/demo-smoke.sh
```

If this passes, core demo is ready.

## 30-second flow (recommended)
1. Open dashboard → Insights → **URL Safety Check**
2. Paste a suspicious message/link (or click "Suspicious message")
3. Show result: `RISKY` + simple explanation + what to do now
4. Open a signed report / verify page (`/verify`)
5. Show `VERIFIED`, then tamper one value and show `NOT VERIFIED`

## 2-minute flow
1. URL Safety Check (suspicious link)
2. Run Sift 360° audit (authorized target)
3. Download/open report (JSON/PDF/HTML)
4. Verify on `/verify` (QR/file/code)
5. Show tamper detection
6. Show Insights → Capacity Prediction (predicted vs measured)

## Commands (backup)

```bash
# URL safety
~/.local/bin/sift urlcheck "http://accounts-google.com.verify-login.xyz/signin" --json

# Verify report
~/.local/bin/sift audit360 verify report.json
```

## Rules
- Test only authorized targets.
- Do not claim 100% safety; URL check is signal-based.
- Prefer local demo targets for stable network/demo.
