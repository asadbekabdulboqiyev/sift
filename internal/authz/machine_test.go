package authz

import (
	"strings"
	"testing"
)

func TestMachineIDStableAndFormatted(t *testing.T) {
	a := MachineID()
	b := MachineID()
	if a != b {
		t.Fatalf("machine id not stable: %q vs %q", a, b)
	}
	if !strings.HasPrefix(a, "MACH-") {
		t.Fatalf("unexpected machine id format: %q", a)
	}
	if len(a) != len("MACH-")+16 {
		t.Fatalf("unexpected machine id length: %q", a)
	}
}
