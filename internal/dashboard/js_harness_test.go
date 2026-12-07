package dashboard

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestWarRoomJSBattery runs the node-based battery for the war-room asset.
//
// The dashboard JavaScript previously had no unit harness at all: a syntax
// check of the concatenated bundle and the browser e2e were the only safety
// net. The battery loads the real asset into a stubbed DOM and pins the
// replay/dedupe/sort/ring invariants over 100 randomized cases. Node is not a
// build dependency of Sift, so the test skips when it is not installed.
func TestWarRoomJSBattery(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	script := filepath.Join("assets", "test", "warroom_battery.js")
	cmd := exec.Command(node, script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("war-room battery failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "ok: 100 warroom cases") {
		t.Fatalf("war-room battery did not report success:\n%s", out)
	}
}
