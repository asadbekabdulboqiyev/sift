# Defense Q&A

Short, honest answers to the questions a judge is most likely to ask. Every
number here was measured on this repository; the limits are stated as limits.

## 1. What is the invention, in one sentence?

A measurement result that a third party can check offline without trusting the
tool or the operator: Merkle-locked raw samples, an Ed25519-signed manifest, a
trust-anchor model, and honest-latency correction, plus a certificate format
that carries the same evidence discipline.

## 2. Load testing already exists. What is new?

The generators are not the invention. The **evidence artifact** is: a signed,
portable bundle whose every claim is recomputable from the raw samples, and two
independent verifiers (Go and JavaScript) that agree on every case. k6,
BlazeMeter, LoadRunner and Locust ship generators; none ships an offline
verifiable evidence artifact.

## 3. What exactly does the verifier check?

Format, key binding, Ed25519 signature, sample count, Merkle root and every
inclusion proof, claim recomputation (percentiles, confidence interval),
per-sample consistency, and, with a trust store, the issuer identity. Exit 0
is PASS, exit 1 is FAIL, so it gates CI.

## 4. Does it prove the target was fast?

No, and it never claims that. It proves the numbers are intact, attributable,
and consistent with the committed raw data. Whether the target is fast is what
the numbers say; whether they can be trusted is what Sift proves.

## 5. What if the generator simply lies about sending traffic?

That is the hardest attack. Today the bundle proves self-consistency, not that
packets reached the target. Target-side nonce corroboration is the **planned**
next step (`vpmp/v2`: a signed per-epoch code the target issues and every
sample echoes). It is a roadmap item, not a shipped feature, and the documents
say so.

## 6. What stops a lying worker?

Nothing in the MVP, and we say so. The Merkle tree and signature stop edits
after signing; a worker that signs its own fiction is a different problem, and
that is what the planned witness would raise the cost of.

## 7. Why Ed25519?

Small keys, deterministic signatures, fast verification in Go and in the
browser's WebCrypto, and a well-reviewed implementation. The proof layer is
RFC 6962-style Merkle trees, which are simple enough to reimplement from the
spec.

## 8. Is this blockchain?

No. A Merkle tree, a signature and an optional append-only transparency log.
No consensus, no tokens, no chain.

## 9. What is the trust model?

A signature alone proves self-consistency. Verification therefore evaluates a
trust store at the certificate's signing time: pinned issuer keys are accepted,
a retired or out-of-window key is not, and unknown status fails closed. You pin
once, out of band.

## 10. What if the operator controls both the generator and the target?

Then the two accounts can be fabricated together. Sift documents this: it is
corroboration, not proof, and it is exactly why the witness pillar is marked
planned.

## 11. How do you know the JavaScript verifier matches Go?

Differential testing, not hope: random certificates render byte-identically in
both (570+ cases across seeds), canonical JSON is compared against Go's
encoder, timestamps and durations against Go's parsers (822 inputs), QR
matrices against the Go encoder, and the parity script compares verdicts on
genuine and tampered bundles. The full benchmark is 10/10 PASS.

## 12. Can I scan the QR with my phone?

Yes: it decodes to the verifier URL with the certificate id and document hash.
The portal then checks a loaded certificate against it: id and hash match, or
it says which one does not. The QR alone cannot verify the certificate (a
certificate is ~100KB, a QR holds ~2KB), and the portal says that instead of
pretending.

## 13. Why also a certificate format?

A bundle is machine evidence; a certificate is the human-readable receipt
(JSON, HTML, PDF) with the same seal, a QR, and an annex. Old versions verify
forever: v1-v4 are separate signed formats and the renderer of each version
stays compatible.

## 14. What is the business model?

Open protocol and free verifier; paid tiers for teams (CI gating, signing
keys, retention) and a certificate-as-a-service stamp. Prices in the pitch are
labelled as designed estimates, not validated revenue.

## 15. What is the biggest weakness?

Two documented ones: the seal block sits outside the document hash (it displays
the signature, so it cannot be inside it), and revocation proofs are optional
for an offline verifier. Both are written down in SECURITY.md section 4.4 with
the v5 plan (docs/V5-PLAN.md) instead of being hidden.

## 16. Why should we believe your benchmark?

Because it is reproducible: `node scripts/full-benchmark.mjs --full` reruns
every comparison, and `make verify`, `make verifier`, `make secrets` are the
gates. The honest limit: some comparisons are against our own reference
implementation; where possible they are against Go's standard library, the
RFC 6962 reference, and Wycheproof vectors.

## 17. What happens if I change one byte?

The verifier exits 1 with the exact failing check. The demo does this live:
intact PASS, one byte changed FAIL, restored PASS.

## 18. Where does the target key come from, and what if the target matches its
own key?

The target key is supplied by the judge/operator with `--target-key`. Without
it the warning says "self-asserted, not an independent party" and verification
fails closed for strong verdicts. Matching its own key is exactly the risk:
then generator and target can collude, which Sift states plainly instead of
pretending the bundle is proof.

## 19. How does this differ from k6, JMeter or Gatling?

They are generators (what to measure). Sift is an evidence layer (how to prove
what was measured): signed manifest, Merkle-locked raw samples, offline
verifier. They ship no offline verifiable bundle; Sift ships both a Go and a
JavaScript verifier that agree on every case.

## 20. Signed results already exist elsewhere (e.g. K-Veritas). What is new
here?

The whole chain is public: an open bundle format, a reference verifier anyone
can reimplement, honest-latency correction, and independent Go/JavaScript/Python
verifiers that must agree or CI fails. A signed PDF from a vendor you cannot
audit is not the same as evidence you can re-derive from raw samples offline.

## 21. Why does a certificate not bind a load test?

A `ss-cert` certificate seals a security assessment (target, verdict, findings)
— not a load bundle. `sift one-flow` deliberately issues no certificate: the
load evidence is the sealed `vpmp` bundle, and a certificate over it would
confuse two different artifacts.

## 22. There are no real users yet. What do you say?

None claimed. The pitch marks every customer figure as estimate and states "no
revenue to date." What exists is reproducible code: `make verify`, `make
verifier`, `make secrets` all pass on a clean clone, and `demo-verified` runs
offline.

## 23. Who wrote the code, and how was AI used?

Honestly: this repository was produced in an AI-assisted workflow. AI drafted
code, tests and documentation, but every substantive change was run through the
same gates (`make verify`, `make verifier`, `make secrets`) before merge. No
substantial change was accepted without those checks, and no number in the
demo was invented.

## 24. Why do 360-degree audit and pentest belong here?

They are consumers of the same evidence discipline: their reports are sealed
into verifiable bundles/certificates too. The load-test bundle is one instance;
360° and pentest reuse the seal, the trust store, and the offline verifier — so
the core is not rewritten per tool.
