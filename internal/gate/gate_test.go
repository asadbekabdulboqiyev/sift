package gate

import (
	"bytes"
	"encoding/json"
	"flag"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
)

func gateTestConfig(t *testing.T, rules ...authz.Rule) Config {
	t.Helper()
	dir := t.TempDir()
	policy := filepath.Join(dir, "policy.json")
	raw, err := json.Marshal(authz.Policy{Mode: authz.ModePermissive, Rules: rules})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(policy, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return Config{
		PolicyPath:  policy,
		AuditPath:   filepath.Join(dir, "audit.jsonl"),
		AdminBypass: func() bool { return false },
	}
}

func TestReplayOperationUsesSharedMetadataRule(t *testing.T) {
	cfg := gateTestConfig(t)
	for _, op := range []authz.Operation{authz.OpLoadTest, authz.OpPentest, authz.OpReplay} {
		out, err := Evaluate(op, []string{"http://169.254.169.254/latest/meta-data/"}, cfg)
		if err != nil {
			t.Fatalf("op %v: %v", op, err)
		}
		if out.Allowed {
			t.Errorf("op %v allowed instance metadata", op)
		}
		if !strings.Contains(strings.ToLower(out.Reason), "metadata") {
			t.Errorf("op %v reason = %q", op, out.Reason)
		}
	}
	if got := OperationName(authz.OpReplay); got != "replay" {
		t.Errorf("OperationName(OpReplay) = %q, want replay", got)
	}
}

func TestReplayApprovesTicketedLoopbackIPs(t *testing.T) {
	cfg := gateTestConfig(t, authz.Rule{
		Pattern: "127.0.0.1", Approver: "qa", Ticket: "CHG-1",
	})
	cfg.Authorized = "CHG-1"

	out, err := Evaluate(authz.OpReplay, []string{"http://127.0.0.1:8080/replay"}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !out.Allowed || len(out.ApprovedIPs) != 1 || !out.ApprovedIPs[0].Equal(netParseLoopback(t)) {
		t.Fatalf("outcome = %+v", out)
	}

	cfg.Authorized = ""
	out, err = Evaluate(authz.OpReplay, []string{"http://127.0.0.1:8080/replay"}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if out.Allowed || !strings.Contains(out.Reason, "--authorized") {
		t.Fatalf("unticketed outcome = %+v", out)
	}
}

func netParseLoopback(t *testing.T) net.IP {
	t.Helper()
	ip := net.ParseIP("127.0.0.1")
	if ip == nil {
		t.Fatal("ParseIP(127.0.0.1) failed")
	}
	return ip
}

func TestAdminBypassNeverUnlocksMetadata(t *testing.T) {
	cfg := gateTestConfig(t)
	cfg.AdminBypass = func() bool { return true }

	out, err := Evaluate(authz.OpLoadTest, []string{"http://169.254.169.254/latest/meta-data/"}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if out.Allowed {
		t.Fatalf("admin bypass unlocked metadata: %+v", out)
	}

	// The same bypass does unlock an ordinary private target.
	out, err = Evaluate(authz.OpLoadTest, []string{"http://10.0.0.1/"}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !out.Allowed || out.Rule != "admin-unlock" {
		t.Fatalf("bypass private = %+v", out)
	}
}

func TestReplayNeverApprovesReservedClassesEvenWithBypass(t *testing.T) {
	cfg := gateTestConfig(t, authz.Rule{Pattern: "224.0.0.1", Approver: "qa", Ticket: "CHG-1"})
	cfg.Authorized = "CHG-1"
	cfg.AdminBypass = func() bool { return true }

	out, err := Evaluate(authz.OpReplay, []string{"http://224.0.0.1/"}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if out.Allowed {
		t.Fatalf("replay to multicast allowed: %+v", out)
	}
}

func TestEvaluatePentestRequiresCoveringTicket(t *testing.T) {
	cfg := gateTestConfig(t, authz.Rule{Pattern: "127.0.0.1", Approver: "qa", Ticket: "CHG-1"})
	target := []string{"http://127.0.0.1:8080/"}

	// No ticket named at all.
	out, err := Evaluate(authz.OpPentest, target, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if out.Allowed || !strings.Contains(out.Reason, "--authorized") {
		t.Fatalf("unticketed pentest = %+v", out)
	}

	// A ticket that no rule covers.
	cfg.Authorized = "CHG-X"
	out, err = Evaluate(authz.OpPentest, target, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if out.Allowed {
		t.Fatalf("non-covering ticket allowed: %+v", out)
	}

	// The covering ticket.
	cfg.Authorized = "CHG-1"
	out, err = Evaluate(authz.OpPentest, target, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !out.Allowed {
		t.Fatalf("covering ticket denied: %+v", out)
	}
}

func TestAllowPrivateControlsRFC1918(t *testing.T) {
	cfg := gateTestConfig(t)
	target := []string{"http://10.0.0.1/"}

	out, err := Evaluate(authz.OpLoadTest, target, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if out.Allowed {
		t.Fatalf("RFC1918 allowed without allow_private: %+v", out)
	}

	cfg.AllowPrivate = true
	out, err = Evaluate(authz.OpLoadTest, target, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !out.Allowed {
		t.Fatalf("RFC1918 denied with allow_private: %+v", out)
	}
}

func TestEnvAllowAddsRule(t *testing.T) {
	cfg := gateTestConfig(t)
	t.Setenv("SIFT_ALLOW", "10.0.0.0/8")

	out, err := Evaluate(authz.OpLoadTest, []string{"http://10.1.2.3/"}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !out.Allowed {
		t.Fatalf("SIFT_ALLOW rule did not authorize: %+v", out)
	}
}

func TestFirstRefusalWins(t *testing.T) {
	cfg := gateTestConfig(t)
	out, err := Evaluate(authz.OpLoadTest, []string{"http://169.254.169.254/", "http://127.0.0.1/"}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if out.Allowed {
		t.Fatalf("expected denial: %+v", out)
	}
	if !strings.Contains(strings.ToLower(out.Reason), "metadata") {
		t.Fatalf("reason should explain the first refusal, got %q", out.Reason)
	}
}

func TestBypassSeam(t *testing.T) {
	if (Config{AdminBypass: func() bool { return true }}).Bypass() != true {
		t.Fatal("Bypass() should use the injected seam")
	}
	if (Config{AdminBypass: func() bool { return false }}).bypassActive() {
		t.Fatal("bypassActive() should be false when the seam is false")
	}
}

func testHooks() (Hooks, *bytes.Buffer, *int) {
	buf := &bytes.Buffer{}
	code := -1
	h := Hooks{
		Stderr: func() io.Writer { return buf },
		Exit:   func(c int) { code = c },
		Fatal:  func(err error) { panic(err) },
	}
	return h, buf, &code
}

func TestEnforceAllowedPrintsOK(t *testing.T) {
	cfg := gateTestConfig(t)
	h, buf, code := testHooks()

	out := Enforce(authz.OpLoadTest, []string{"https://example.com/"}, nil, cfg, h)
	if !out.Allowed {
		t.Fatalf("public target denied: %+v", out)
	}
	if *code != -1 {
		t.Fatalf("exit called on an allowed run: %d", *code)
	}
	if !strings.Contains(buf.String(), "authorization: ok") {
		t.Fatalf("stderr = %q", buf.String())
	}
}

func TestEnforceDeniedExitsWithDeniedCode(t *testing.T) {
	cfg := gateTestConfig(t)
	h, buf, code := testHooks()

	out := Enforce(authz.OpLoadTest, []string{"http://169.254.169.254/"}, nil, cfg, h)
	if out.Allowed {
		t.Fatalf("metadata target allowed: %+v", out)
	}
	if *code != DeniedExitCode {
		t.Fatalf("exit code = %d, want %d", *code, DeniedExitCode)
	}
	if !strings.Contains(buf.String(), "BLOCKED by authorization policy") {
		t.Fatalf("denial banner missing: %q", buf.String())
	}
}

func TestEnforceEmptyTargetsAllows(t *testing.T) {
	cfg := gateTestConfig(t)
	h, _, code := testHooks()
	out := Enforce(authz.OpLoadTest, nil, nil, cfg, h)
	if !out.Allowed || *code != -1 {
		t.Fatalf("empty targets = %+v exit=%d", out, *code)
	}
}

func TestEnforceAdminBypassWarns(t *testing.T) {
	cfg := gateTestConfig(t)
	cfg.AdminBypass = func() bool { return true }
	h, buf, _ := testHooks()

	out := Enforce(authz.OpLoadTest, []string{"http://10.0.0.1/"}, nil, cfg, h)
	if !out.Allowed {
		t.Fatalf("bypass private denied: %+v", out)
	}
	if !strings.Contains(buf.String(), "ADMIN BYPASS ACTIVE") {
		t.Fatalf("bypass warning missing: %q", buf.String())
	}
}

func TestDecisionRecordsAudit(t *testing.T) {
	cfg := gateTestConfig(t)
	h, _, _ := testHooks()

	out := Decision(authz.OpLoadTest, []string{"https://example.com/"}, []string{"sift", "run"}, cfg, h)
	if !out.Allowed {
		t.Fatalf("decision denied: %+v", out)
	}
	entries, err := authz.ReadAll(cfg.AuditPath)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("audit entries = %d, want 1", len(entries))
	}
	if entries[0].Action == "" || !entries[0].Allowed {
		t.Fatalf("audit entry = %+v", entries[0])
	}
}

func TestRecordStrictAuditFailsOnBadPath(t *testing.T) {
	dir := t.TempDir() // a directory cannot be opened as the audit log file
	h, _, _ := testHooks()

	if err := Record(authz.Entry{Action: "x"}, Config{AuditPath: dir, StrictAudit: true}, h); err == nil {
		t.Fatal("expected an error for a strict audit with an unwritable path")
	}
	// Non-strict is best effort and must not fail the run.
	if err := Record(authz.Entry{Action: "x"}, Config{AuditPath: dir}, h); err != nil {
		t.Fatalf("non-strict audit returned %v, want nil", err)
	}
}

func TestBindFlagsAndAddFlags(t *testing.T) {
	var c Config
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	AddFlags(fs, &c)
	if err := fs.Parse([]string{"--authorized", "CHG-9", "--allow-private", "--policy", "/tmp/p.json"}); err != nil {
		t.Fatal(err)
	}
	if c.Authorized != "CHG-9" || !c.AllowPrivate || c.PolicyPath != "/tmp/p.json" {
		t.Fatalf("parsed config = %+v", c)
	}

	var authorized string
	var allow bool
	fs2 := flag.NewFlagSet("test2", flag.ContinueOnError)
	BindFlags(fs2, Bindings{Authorized: &authorized, AllowPrivate: &allow})
	if err := fs2.Parse([]string{"--authorized", "A", "--allow-private"}); err != nil {
		t.Fatal(err)
	}
	if authorized != "A" || !allow {
		t.Fatalf("bindings = %q %v", authorized, allow)
	}
}

func TestAuditPathPrecedence(t *testing.T) {
	if got := (Config{AuditPath: "/explicit.jsonl"}).auditPath(); got != "/explicit.jsonl" {
		t.Fatalf("explicit audit path = %q", got)
	}
	t.Setenv("SIFT_AUDIT_LOG", "/from/env.jsonl")
	if got := (Config{}).auditPath(); got != "/from/env.jsonl" {
		t.Fatalf("env audit path = %q", got)
	}
}
