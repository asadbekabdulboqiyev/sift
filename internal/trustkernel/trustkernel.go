// Package trustkernel holds the shared cryptographic-encoding primitives
// every signed artifact in Sift depends on: the canonical JSON encoding
// and the RFC 6962 Merkle tree hash.
//
// It exists because each producer package previously reimplemented these
// rules (audit W7, 2026-12-08): a canonicalization fix had to be made —
// and golden-tested — once per package. trustkernel is a leaf package
// (no internal imports); domain packages keep their signed *envelopes*
// and call these primitives underneath. Byte compatibility is guarded
// by per-package golden tests (bounty, translog RFC6962 vectors, attest
// goldens) which must pass unchanged after any migration onto this
// package.
package trustkernel
