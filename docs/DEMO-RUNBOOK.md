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

## War Room segment (live 360° audit)

Show this after the URL-safety check. It is the "hacker view": the attack
graph, the load ramp and the cryptographic seal, all live in one panel.

**Before starting (local demo target only):**

```bash
sift demo-store -addr 127.0.0.1:8090 &
# Use one isolated SIFT_HOME for both commands so the authorization matches:
SIFT_HOME=/tmp/sift-demo sift authorize add --pattern 127.0.0.1 \
  --approver demo --ticket DEMO-360 --reason "local demo target"
SIFT_HOME=/tmp/sift-demo SIFT_TRANSPARENCY=1 SIFT_TRANSPARENCY_WITNESS=1 \
  sift dashboard --listen 127.0.0.1:19010 &
```

The two transparency flags matter: with them on, the seal steps are really
performed (Ed25519 signature, STL Merkle anchor, witness cosignature). With
transparency disabled the War Room honestly reports `skipped` instead — do
not present a skipped step as anchored.

**In the dashboard:**

1. Overview → **Sift 360° Audit** → **USE VOLTSTORE DEMO** (fills `http://127.0.0.1:8090`).
2. Leave the mode on **STANDARD** and tick *"I confirm explicit authorization to test this target."*
3. Click **RUN SIFT 360° AUDIT** and narrate the three panels as they fill:
   - **Threat Feed & Attack Graph** — each weakness appears live with severity, score and ATT&CK/OWASP tags.
   - **Load Pulse & Breaking-Point Meter** — RPS/p99/errors as the ramp climbs; the breaking point is measured, e.g. *"Breaking point at 46 users"* in the capture below (your numbers will differ per machine — say so).
   - **Cryptographic Seal** — `Signed → Merkle Logged (Leaf #N) → Witness Cosigned`, ending with the **SEALED** badge and the one-click **INSPECT / VERIFY CERTIFICATE** button.
4. Click **INSPECT / VERIFY CERTIFICATE** (or **OPEN VERIFY PAGE** on the scorecard) to hand over to the tamper check below.

![War Room sealed: threat feed, load pulse with breaking point, and the three seal steps](images/12-warroom-sealed.png)

![Executive scorecard after the War Room run: signed downloads and independent verification](images/13-warroom-scorecard.png)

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
