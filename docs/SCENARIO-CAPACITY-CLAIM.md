# Scenario: checking a contractor's capacity claim

A customer is told: "the site handles 10,000 users". Nothing in a normal
load-test report lets the customer check that sentence. This walk-through does
it with Sift, end to end, on the bundled demo target.

Every number below is a model-based estimate where the Digital Twin is
involved, and every step is reproducible with the commands shown.

## 1. Measure the service

```bash
Sift keygen --out demo.key
Sift run --url http://127.0.0.1:8090/health --rps 100 --users 10 \
         --duration 12 --coordinated-omission --allow-private \
         --emit-bundle demo-bundle.json --bundle-key demo.key \
         --report-dir reports
```

This writes a signed `vpmp/v1` bundle, a samples sidecar, and a report JSON.
The run is short on purpose: the point is the evidence, not the throughput.

## 2. Verify the evidence offline

```bash
Sift verify --bundle demo-bundle.json --samples demo-bundle.samples.jsonl
```

Exit `0` means every check passed (signature, Merkle root, sample count, claim
recomputation, per-sample consistency). One changed byte exits `1`. No network,
no key server.

## 3. Ask the capacity question

```bash
Sift simulate fit --report reports/<run>.json --out twin
Sift simulate run --model twin/twin-model.json --scenario likely \
                  --users 10000 --sla-p99-ms 2000
```

The Digital Twin answers the what-if without touching the service. On the demo
target it reports:

- breach probability: **100%** (errors, not latency) for 10,000 users;
- predicted error rate: **~29.7%**;
- extrapolation: far beyond the fitted load, so the result is labelled
  **out-of-distribution** and the uncertainty band is widened.

The claim "10,000 users" is therefore **not supported** by the measurement. A
customer who wants it supported asks the contractor for a bundle that does.

## What this proves

- The raw evidence is intact and attributable (signed bundle, Merkle-locked
  samples).
- The latency numbers are coordinated-omission corrected, with a confidence
  interval.
- The capacity answer is a labelled estimate with an explicit out-of-distribution
  warning, not a fabricated number.

## What it does not prove

- The Twin is a model fitted from one operating point; it estimates, it does not
  guarantee.
- The target here is the local demo server. The same commands work against a
  real service you are allowed to test.
- The bundle proves integrity and attribution, not that the operator was
  honest about which service it measured: pin the issuer to bind identity.
