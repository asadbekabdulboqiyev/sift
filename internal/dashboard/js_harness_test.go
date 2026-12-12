package dashboard

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// runJSBattery runs one node-based battery from assets/test and requires its
// success marker in the output. Node is not a build dependency of Sift, so the
// caller skips when it is not installed.
func runJSBattery(t *testing.T, script, want string) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	cmd := exec.Command(node, filepath.Join("assets", "test", script))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s failed: %v\n%s", script, err, out)
	}
	if !strings.Contains(string(out), want) {
		t.Fatalf("%s did not report success:\n%s", script, out)
	}
}

// TestWarRoomJSBattery runs the node-based battery for the war-room asset.
//
// The dashboard JavaScript previously had no unit harness at all: a syntax
// check of the concatenated bundle and the browser e2e were the only safety
// net. The battery loads the real asset into a stubbed DOM and pins the
// replay/dedupe/sort/ring invariants over 100 randomized cases.
func TestWarRoomJSBattery(t *testing.T) {
	runJSBattery(t, "warroom_battery.js", "ok: 100 warroom cases")
}

// TestTemplatesJSBattery runs the node-based battery for the templates panel.
//
// The panel's gallery and file loading are pure DOM logic with no Go
// counterpart, so only a browser e2e covered them. The battery loads the real
// asset into a stubbed DOM and pins the catalog shape, example loading, the
// unknown-key no-op, file read success/failure and the pick-button contract
// over 100 randomized load orders.
func TestTemplatesJSBattery(t *testing.T) {
	runJSBattery(t, "templates_battery.js", "ok: 100 templates cases")
}

// TestCertificateJSBattery runs the node-based battery for the certificate
// asset.
//
// The QR payload is what a scanned certificate resolves to, so its encoding
// contract is security-relevant and has no Go counterpart: ids round-trip
// exactly through the verifier URL and an over-long payload degrades to the
// compact form instead of an unscannable code.
func TestCertificateJSBattery(t *testing.T) {
	runJSBattery(t, "certificate_battery.js", "ok: 100 certificate cases")
}

// TestRenderJSBattery runs the node-based battery for the render asset.
//
// The status-code panel is DOM-built logic with no Go counterpart: an empty
// map must render a note (not an empty panel), every key one row in the
// panel's own order, each bar the key's share of the total, the colour class
// following the status bucket, and a zero total 0% instead of NaN.
func TestRenderJSBattery(t *testing.T) {
	runJSBattery(t, "render_battery.js", "ok: 100 render cases")
}

// TestTranslogJSBattery runs the node-based battery for the translog asset.
//
// The browser-side Merkle verification is deliberately an independent RFC 6962
// reimplementation with no Go counterpart, so nothing else pins it: the
// battery cross-checks it against a separately written recursive reference
// (MTH/PATH) over 100 randomized (size, index) pairs and requires tampered
// leaves, roots and proof nodes, truncated or extended proofs and the wrong
// index to be rejected. Proven to catch a swapped-hash mutation.
func TestTranslogJSBattery(t *testing.T) {
	runJSBattery(t, "translog_battery.js", "ok: 100 translog cases")
}

// TestBreakingJSBattery runs the node-based battery for the breaking-point
// asset.
//
// bpCardHTML interpolates server-derived strings into HTML and bpCurveSVG into
// SVG attributes, with no Go counterpart: the battery pins bpEsc/bpNum, proves
// that a hostile payload in every string field leaves the tag structure
// unchanged, and requires no NaN/Infinity/undefined in the output for
// JSON-valid (including missing or wrongly typed) fields. It found a real NaN
// leak in the SVG coordinates, fixed in the asset.
func TestBreakingJSBattery(t *testing.T) {
	runJSBattery(t, "breaking_battery.js", "ok: 100 breaking cases")
}

// TestTrustJSBattery runs the node-based battery for the trust store and the
// lifecycle timeline.
//
// Both renderers write server-derived strings into the DOM, so the battery
// loads the real certificate helpers, records every innerHTML assignment (it
// must stay zero: everything goes through textContent) and pins the label
// fallback chain, the fingerprint prefix, the status bits, the tl-<state>
// class and the joined detail line over 100 randomized shapes.
func TestTrustJSBattery(t *testing.T) {
	runJSBattery(t, "trust_battery.js", "ok: 100 trust cases")
}

// TestStateJSBattery runs the node-based battery for the state asset.
//
// pushHist is the capped ring every live chart reads, lsGet/lsSet are the only
// localStorage accessors (they must never throw), scheduleRender coalesces
// bursts into one frame, and refreshHistory renders each panel once: the
// battery pins all four, including 100 randomized ring sequences.
func TestStateJSBattery(t *testing.T) {
	runJSBattery(t, "state_battery.js", "ok: 100 state cases")
}

// TestActionsJSBattery runs the node-based battery for the run actions.
//
// The config round-trip reads localStorage, which the browser shares with
// anything else on the origin: saveLastConfig must store only the whitelisted
// keys, and restoreLastConfig must ignore corrupt JSON and wrongly typed or
// out-of-range values. clampSlider, selectHasOption and syncStageChips are
// pinned too.
func TestActionsJSBattery(t *testing.T) {
	runJSBattery(t, "actions_battery.js", "ok: actions cases")
}

// TestPentestJSBattery runs the node-based battery for the pentest renderer.
//
// pentestRender writes server-provided text into innerHTML: the battery loads
// the real shared esc helper and requires a hostile capacity note and evidence
// level to be escaped in both capacity branches, without double-escaping a
// plain note. The Go server sends a constant note today, so the renderer must
// not depend on that staying true.
func TestPentestJSBattery(t *testing.T) {
	runJSBattery(t, "pentest_battery.js", "ok: pentest cases")
}

// TestScanPanelsJSBattery runs the node-based battery for the OWASP scan panel.
//
// The panel writes target-derived strings into the page, so the battery pins
// the status mapping (NOT TESTED is never a pass), the row shape (four cells,
// badge class, at most four findings plus a more row, evidence only for a
// matching title), textContent-only rendering with a hostile payload, and the
// structural invariant that the findings wrap keeps its children across
// renders (a past bug orphaned the list after the first scan).
func TestScanPanelsJSBattery(t *testing.T) {
	runJSBattery(t, "scan_panels_battery.js", "ok: scan-panel cases")
}

// TestShellJSBattery runs the node-based battery for the view shell.
//
// showView is the dashboard's router: it decides which view is visible, which
// sidebar link is active and what gets persisted. The battery pins that an
// unknown stored or requested id is ignored, a throwing localStorage degrades
// quietly, silent navigation does not persist, the per-view loaders and admin
// tracking fire, and the Alt+<n> and secret-hash/five-click reveals work.
func TestShellJSBattery(t *testing.T) {
	runJSBattery(t, "shell_battery.js", "ok: shell cases")
}

// TestAdminJSBattery runs the node-based battery for the admin bypass panel.
//
// The bypass disables authorization, so its display must not lie: the battery
// pins the ON/OFF text and class, seconds_left as authoritative with
// expires_at only a fallback, no NaN countdown for a malformed timestamp, the
// padded countdown format, exactly one status refetch at expiry (no request
// storm) and the interval lifecycle.
func TestAdminJSBattery(t *testing.T) {
	runJSBattery(t, "admin_battery.js", "ok: admin cases")
}

// TestOnboardingJSBattery runs the node-based battery for the onboarding and
// field-hint logic.
//
// The first-run decision reads history, run status and a stored dismissal, and
// updateFieldHints shows only the fields the selected profile and protocol
// apply to while keeping the sliders in sync. The battery pins all of it,
// including the clamp and the non-numeric input path.
func TestOnboardingJSBattery(t *testing.T) {
	runJSBattery(t, "onboarding_battery.js", "ok: onboarding cases")
}

// TestAttackGraphJSBattery runs the node-based battery for the attack-surface
// graph.
//
// The graph renders target-derived pentest data into SVG: the battery pins one
// node group per node, one edge per existing endpoint pair (an edge to a
// missing node is dropped), the shared-node reference badge, the keyboard
// contract on weakness nodes, the untruncated label in the title, no
// accumulation on re-render, and - the security property - that innerHTML is
// never assigned.
func TestAttackGraphJSBattery(t *testing.T) {
	runJSBattery(t, "attack_graph_battery.js", "ok: attack-graph cases")
}

// TestCertificateVerifyJSBattery runs the node-based battery for the
// certificate verify flow.
//
// certVerifyFile decides what Content-Type the uploaded bytes are sent as
// (PDF by name or MIME as a buffer, HTML by name, MIME or a leading '<', JSON
// only when it parses) and renders the verdict. The battery pins that decision,
// the unsupported-file path (nothing is sent), and the VALID/REVOKED/INVALID/
// transport branches - including a VALID response without a document hash,
// which used to dereference an undefined variable and fall into the generic
// error path.
func TestCertificateVerifyJSBattery(t *testing.T) {
	runJSBattery(t, "certificate_verify_battery.js", "ok: certificate-verify cases")
}

// TestAttestationJSBattery runs the node-based battery for the attestation
// card.
//
// The card is a trust display: the battery pins the hidden empty state, the
// fingerprint fallbacks, the reset status, the download button wiring - and,
// most importantly, the fail-closed verify matrix: valid=true is only shown as
// a plain pass when issuerTrusted is exactly true; a missing signal is
// 'VALID (UNPINNED)' with the bad class, never a pass.
func TestAttestationJSBattery(t *testing.T) {
	runJSBattery(t, "attestation_battery.js", "ok: attestation cases")
}

// TestScannersJSBattery runs the node-based battery for the scanner panels.
//
// All nine renderers (crawl, fuzz, subdomain, portscan, dirbust, sslscan, jwt,
// graphql, websocket) are driven with hostile payloads and must not throw,
// must never assign innerHTML and must show the payload literally. It found a
// real ReferenceError: crawlRender wrote 'crawlGate' instead of '_crawlGate',
// so every completed crawl failed after rendering most of the panel.
func TestScannersJSBattery(t *testing.T) {
	runJSBattery(t, "scanners_battery.js", "ok: scanner cases")
}
