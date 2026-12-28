package main

import (
	"strings"
	"testing"
)

func TestAdminCommandRemovedExitError(t *testing.T) {
	res := runCLIInProcess(t, "admin")
	if res.code == 0 {
		t.Fatalf("expected non-zero exit for removed admin command, got 0; stdout=%q stderr=%q", res.stdout, res.stderr)
	}
	joined := res.stdout + res.stderr
	if !strings.Contains(strings.ToLower(joined), "removed") && !strings.Contains(joined, "AEGIS-CORE") {
		t.Fatalf("expected removed/exclusive message, got: %q", joined)
	}
}

func TestTicketInspectRequiresTicket(t *testing.T) {
	t.Setenv("SIFT_TICKET", "")
	res := runCLIInProcess(t, "ticket", "inspect")
	if res.code == 0 {
		t.Fatalf("expected exit error, got 0")
	}
}
