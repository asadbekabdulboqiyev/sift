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
const els = new Map();
const el = (id) => {
  if (!els.has(id)) els.set(id, new Proxy({}, {get: (t, k) => k === 'style' ? (t.style || (t.style = {})) : (k === 'addEventListener' ? () => {} : t[k]), set: (t, k, v) => { t[k] = v; return true; }}));
  return els.get(id);
};
const ctx = {crypto: globalThis.crypto, TextEncoder, URLSearchParams, console,
  location: {search: ''}, document: {getElementById: el, querySelector: () => el('query')},
  window: {}, fetch: async () => ({ok: false, status: 0, json: async () => ({})})};
vm.createContext(ctx);
vm.runInContext(src, ctx);
(async () => {
  const good = await ctx.verifyEmbeddedProof(bundle);
  const bad = JSON.parse(JSON.stringify(bundle));
  bad.audit_path = bad.audit_path.map((x, i) => i ? x : '00'.repeat(32));
  if (bad.audit_path.length === 0) bad.tree_head.root_hash = '00'.repeat(32);
  const tampered = await ctx.verifyEmbeddedProof(bad);
  const at = Date.parse('2026-06-01T00:00:00Z');
  const issuer = {
    activeInWindow: ctx.issuerKeyUsable({status: 'active', not_before: '2026-01-01T00:00:00Z', not_after: '2026-12-01T00:00:00Z'}, at),
    expired: ctx.issuerKeyUsable({status: 'active', not_after: '2026-05-01T00:00:00Z'}, at),
    supersededBefore: ctx.issuerKeyUsable({status: 'superseded', not_after: '2026-06-02T00:00:00Z'}, at),
    supersededAt: ctx.issuerKeyUsable({status: 'superseded', not_after: '2026-06-01T00:00:00Z'}, at),
    compromised: ctx.issuerKeyUsable({status: 'compromised'}, at),
    malformed: ctx.issuerKeyUsable({status: 'active', not_after: 'nope'}, at),
    unlisted: ctx.issuerKeyUsable(null, at)
  };
  // The risk gate: an unrecognized label must fail closed, a verdict
  // sentence must be parsed by the word it contains, and a low score or an
  // invalid signature must fail regardless of the label.
  const api = ctx.window.__siftVerify;
  const gate = (valid, score, label) => {
    api.updateGate(valid, {assessment: {risk_score: score, ...label}}, null);
    return ctx.document.getElementById('gateVerdict').textContent;
  };
  const gates = {
    highVerdict: gate(true, 95, {verdict: 'HIGH RISK -- Urgent remediation recommended'}),
    passVerdict: gate(true, 95, {verdict: 'PASS', grade: 'A'}),
    lowLevel: gate(true, 95, {risk_level: 'low'}),
    criticalLevel: gate(true, 95, {risk_level: 'critical'}),
    gradeF: gate(true, 95, {grade: 'F'}),
    unknownLabel: gate(true, 95, {risk_level: 'mystery'}),
    lowScore: gate(true, 36, {risk_level: 'low'}),
    invalidSignature: gate(false, 95, {risk_level: 'low'}),
    ranks: {
      highSentence: api.riskRank('HIGH RISK -- Urgent remediation recommended'),
      low: api.riskRank('low'),
      unknown: api.riskRank('mystery'),
      gradeA: api.riskRank('A'),
      gradeF: api.riskRank('F')
    }
  };
  console.log(JSON.stringify({good, tampered, issuer, gates}));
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
		Gates struct {
			HighVerdict      string `json:"highVerdict"`
			PassVerdict      string `json:"passVerdict"`
			LowLevel         string `json:"lowLevel"`
			CriticalLevel    string `json:"criticalLevel"`
			GradeF           string `json:"gradeF"`
			UnknownLabel     string `json:"unknownLabel"`
			LowScore         string `json:"lowScore"`
			InvalidSignature string `json:"invalidSignature"`
			Ranks            struct {
				HighSentence int `json:"highSentence"`
				Low          int `json:"low"`
				Unknown      int `json:"unknown"`
				GradeA       int `json:"gradeA"`
				GradeF       int `json:"gradeF"`
			} `json:"ranks"`
		} `json:"gates"`
		Good struct {
			Inclusion bool  `json:"inclusion"`
			Head      *bool `json:"head"`
			Witness   *bool `json:"witness"`
		} `json:"good"`
		Tampered struct {
			Inclusion bool `json:"inclusion"`
		} `json:"tampered"`
		Issuer map[string]struct {
			Usable bool `json:"usable"`
		} `json:"issuer"`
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
	// The browser's key rule must agree with the Go trust store, including the
	// fail-closed cases.
	for name, want := range map[string]bool{
		"activeInWindow": true, "expired": false, "supersededBefore": true,
		"supersededAt": false, "compromised": false, "malformed": false, "unlisted": false,
	} {
		if got := res.Issuer[name].Usable; got != want {
			t.Errorf("issuer %s usable = %v, want %v", name, got, want)
		}
	}

	// The risk gate must never show PASS for a label it did not understand,
	// nor for a high/critical label, a low score or an invalid signature.
	for name, want := range map[string]string{
		"highVerdict":      "FAIL",
		"passVerdict":      "PASS",
		"lowLevel":         "PASS",
		"criticalLevel":    "FAIL",
		"gradeF":           "FAIL",
		"unknownLabel":     "FAIL",
		"lowScore":         "FAIL",
		"invalidSignature": "FAIL",
	} {
		var got string
		switch name {
		case "highVerdict":
			got = res.Gates.HighVerdict
		case "passVerdict":
			got = res.Gates.PassVerdict
		case "lowLevel":
			got = res.Gates.LowLevel
		case "criticalLevel":
			got = res.Gates.CriticalLevel
		case "gradeF":
			got = res.Gates.GradeF
		case "unknownLabel":
			got = res.Gates.UnknownLabel
		case "lowScore":
			got = res.Gates.LowScore
		case "invalidSignature":
			got = res.Gates.InvalidSignature
		}
		if got != want {
			t.Errorf("risk gate %s = %q, want %q", name, got, want)
		}
	}
	for name, want := range map[string]int{
		"highSentence": 3, "low": 1, "unknown": 0, "gradeA": 1, "gradeF": 4,
	} {
		var got int
		switch name {
		case "highSentence":
			got = res.Gates.Ranks.HighSentence
		case "low":
			got = res.Gates.Ranks.Low
		case "unknown":
			got = res.Gates.Ranks.Unknown
		case "gradeA":
			got = res.Gates.Ranks.GradeA
		case "gradeF":
			got = res.Gates.Ranks.GradeF
		}
		if got != want {
			t.Errorf("riskRank %s = %d, want %d", name, got, want)
		}
	}
}
