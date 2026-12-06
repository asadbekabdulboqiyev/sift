package dashboard

// verify_browser_test.go runs the /verify page's independent JavaScript
// verifier under node. It is not decoration: the first version of the Merkle
// check passed only because the test bundle had one leaf and an empty audit
// path. A real multi-leaf bundle exposed two bugs (a missing shift after the
// left-branch step, and checking fn instead of sn at the end). This test keeps
// that honest by exercising a genuine proof through the exact script the page
// serves.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/translog"
)

const browserVerifyHarness = `
const fs = require('fs'), vm = require('vm');
const src = fs.readFileSync(process.argv[2], 'utf8');
const bundle = JSON.parse(fs.readFileSync(process.argv[3], 'utf8'));
const stub = new Proxy({}, {get: (t, k) => k === 'style' ? {} : (k === 'addEventListener' ? () => {} : undefined), set: () => true});
const ctx = {crypto: globalThis.crypto, TextEncoder, URLSearchParams, console,
  location: {search: ''}, document: {getElementById: () => stub, querySelector: () => stub},
  window: {}, fetch: async () => ({ok: false, status: 0, json: async () => ({})})};
vm.createContext(ctx);
vm.runInContext(src, ctx);
(async () => {
  const good = await ctx.verifyEmbeddedProof(bundle);
  const bad = JSON.parse(JSON.stringify(bundle));
  bad.audit_path = bad.audit_path.map((x, i) => i ? x : '00'.repeat(32));
  if (bad.audit_path.length === 0) bad.tree_head.root_hash = '00'.repeat(32);
  const tampered = await ctx.verifyEmbeddedProof(bad);
  console.log(JSON.stringify({good, tampered}));
})();
`

func TestBrowserVerifierUnderNode(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	dir := t.TempDir()

	// A real bundle from a multi-leaf log, with a witness cosignature.
	l, err := translog.Open(filepath.Join(dir, "log"))
	if err != nil {
		t.Fatal(err)
	}
	artifact := []byte("browser-verified artifact")
	var idx int64
	for i := 0; i < 3; i++ {
		if _, err := l.Append([]byte{byte('a' + i)}); err != nil {
			t.Fatal(err)
		}
	}
	idx, _, err = l.Anchor("certificate", "ss-cert-browser", artifact)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := l.Append([]byte{byte('x' + i)}); err != nil {
			t.Fatal(err)
		}
	}
	w, err := translog.OpenWitness(filepath.Join(dir, "witness"))
	if err != nil {
		t.Fatal(err)
	}
	head := l.TreeHead()
	cosig, err := w.Cosign(head, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := l.Bundle(idx, &head, &cosig)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.AuditPath) < 2 {
		t.Fatalf("expected a multi-element audit path, got %d", len(b.AuditPath))
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	bundlePath := filepath.Join(dir, "bundle.json")
	if err := os.WriteFile(bundlePath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	// Extract exactly the inline script the page serves.
	page := verifyPageHTML
	start := strings.Index(page, "<script>")
	end := strings.LastIndex(page, "</script>")
	if start < 0 || end < start {
		t.Fatal("verify page has no script")
	}
	scriptPath := filepath.Join(dir, "verify.js")
	if err := os.WriteFile(scriptPath, []byte(page[start+len("<script>"):end]), 0o600); err != nil {
		t.Fatal(err)
	}
	harnessPath := filepath.Join(dir, "harness.js")
	if err := os.WriteFile(harnessPath, []byte(browserVerifyHarness), 0o600); err != nil {
		t.Fatal(err)
	}

	out, err := exec.Command(node, harnessPath, scriptPath, bundlePath).CombinedOutput()
	if err != nil {
		t.Fatalf("node harness: %v\n%s", err, out)
	}
	var res struct {
		Good struct {
			Inclusion bool  `json:"inclusion"`
			Head      *bool `json:"head"`
			Witness   *bool `json:"witness"`
		} `json:"good"`
		Tampered struct {
			Inclusion bool `json:"inclusion"`
		} `json:"tampered"`
	}
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatalf("parse harness output: %v\n%s", err, out)
	}
	if !res.Good.Inclusion {
		t.Error("browser verifier rejected a valid inclusion path")
	}
	if res.Good.Head != nil && !*res.Good.Head {
		t.Error("browser verifier rejected the tree head signature")
	}
	if res.Good.Witness != nil && !*res.Good.Witness {
		t.Error("browser verifier rejected the witness cosignature")
	}
	if res.Tampered.Inclusion {
		t.Error("browser verifier accepted a tampered audit path")
	}
}
