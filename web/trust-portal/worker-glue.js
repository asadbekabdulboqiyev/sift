// worker-glue.js - runs inside the Blob worker, after the inlined verifier.
//
// The page builds the worker from vpmp.mjs verbatim plus this handler, so the
// code doing off-main-thread verification is the same tested module, not a
// copy with its own bugs.

self.onmessage = async (event) => {
  const { id, bundleText, samplesText } = event.data || {};
  try {
    const report = await verifyBundle(bundleText, samplesText ?? null, {});
    self.postMessage({ id, ok: true, report });
  } catch (err) {
    self.postMessage({ id, ok: false, error: String((err && err.message) || err) });
  }
};
