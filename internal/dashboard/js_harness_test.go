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
