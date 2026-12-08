package app

import (
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
)

func TestScanScope(t *testing.T) {
	if got := ScanScope(true, []string{"x"}, "example.com"); got != nil {
		t.Errorf("allow-all scope = %v, want nil", got)
	}
	if got := ScanScope(false, []string{"a", "b"}, "example.com"); len(got) != 2 || got[0] != "a" {
		t.Errorf("explicit scope = %v", got)
	}
	if got := ScanScope(false, nil, "example.com"); len(got) != 1 || got[0] != "example.com" {
		t.Errorf("default scope = %v, want [example.com]", got)
	}
}

func TestNewScanGuardWiresDialControl(t *testing.T) {
	gate, err := NewScanGuard([]string{"example.com"}, false, true, false, 50, 400, 10*time.Second, authz.ClassPublic)
	if err != nil {
		t.Fatal(err)
	}
	if gate.DialControl() == nil {
		t.Fatal("guard dial control is nil; sockets would bypass the decision class")
	}
	if err := gate.DialControl()("tcp", "127.0.0.1:1", nil); err == nil {
		t.Error("dial control allowed loopback under ClassPublic")
	}
}
