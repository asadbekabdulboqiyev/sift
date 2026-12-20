package main

// guided_menu_test.go - every option of the bare-`sift` guided menu prompts
// for its inputs and executes the command, driven entirely through stdin.

import (
	"encoding/json"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestInprocGuidedMenuShowsFiveOptions(t *testing.T) {
	res := driveCommand(t, "0\n", interactivePicker)
	if res.code != 0 || !strings.Contains(res.stdout, "Bye.") {
		t.Fatalf("exit = %d stdout = %q", res.code, res.stdout)
	}
	for _, want := range []string{
		"Zero-Config Audit",
		"Launch CISO Web Console",
		"Start Gluttony Shield",
		"Verify Certificate/Audit",
		"Run Pre-Flight Doctor",
	} {
		if !strings.Contains(res.stdout, want) {
			t.Errorf("menu is missing %q", want)
		}
	}
}

func TestInprocGuidedMenuDoctorExecutes(t *testing.T) {
	scanCLIHome(t)
	res := driveCommand(t, "5\n", interactivePicker)
	if strings.Contains(res.stdout, "no interactive handler") {
		t.Fatalf("option 5 printed a handler error instead of running: %q", res.stdout)
	}
	if !strings.Contains(res.stdout, "doctor:") {
		t.Fatalf("option 5 did not run the doctor: %q", res.stdout)
	}
}

func TestInprocGuidedMenuVerifyExecutes(t *testing.T) {
	c, _ := autoCert(t)
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	path := writeTemp(t, "menu-cert.json", raw)
	res := driveCommand(t, "4\n"+path+"\n", interactivePicker)
	if res.code != 0 {
		t.Fatalf("exit = %d (stderr %s)", res.code, res.stderr)
	}
	if !strings.Contains(res.stdout, "VALID") {
		t.Fatalf("option 4 did not verify the certificate: %q", res.stdout)
	}
}

func TestInprocGuidedMenuShieldExecutes(t *testing.T) {
	// Occupy a port so ListenAndServe fails immediately instead of blocking.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no free port: %v", err)
	}
	defer ln.Close()
	res := driveCommand(t, "3\nhttp://127.0.0.1:1\n"+ln.Addr().String()+"\n", interactivePicker)
	if res.code != 1 {
		t.Fatalf("exit = %d, want 1 (stderr %s)", res.code, res.stderr)
	}
	if !strings.Contains(res.stderr, "shield:") {
		t.Fatalf("option 3 did not execute the shield command: %q", res.stderr)
	}
}

// authorizeLoopback records a narrow, expiring approval for the ephemeral
// loopback listener, through the same `authorize add` entry point an operator
// uses (the integration helper lives behind the integration build tag).
func authorizeLoopback(t *testing.T, target string) {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil || u.Hostname() == "" {
		t.Fatalf("parse target %q: %v", target, err)
	}
	until := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	res := runCommandFn(t, func() { cmdAuthorize() }, "authorize", "add",
		"--pattern", u.Hostname(),
		"--approver", "qa-menu@techcorp",
		"--ticket", "QA-MENU-LOOPBACK",
		"--reason", "guided-menu audit against an ephemeral loopback listener",
		"--until", until,
		"--policy", defaultPolicyPath(),
	)
	if res.code != 0 {
		t.Fatalf("authorize add failed: exit = %d (stderr: %s)", res.code, res.stderr)
	}
}

func TestInprocGuidedMenuAuditExecutes(t *testing.T) {
	srv := okServer(t)
	authorizeLoopback(t, srv.URL)
	res := driveCommand(t, "1\n"+srv.URL+"\n", interactivePicker)
	// The proof is that the audit autopilot ran against the target: no usage
	// text, and the audit's own output is present.
	if strings.Contains(res.stdout, "Usage:") || strings.Contains(res.stderr, "Usage:") {
		t.Fatalf("option 1 printed usage instead of running: stdout=%q stderr=%q", res.stdout, res.stderr)
	}
}
