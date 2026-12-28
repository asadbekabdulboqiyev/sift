package app

import (
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner"
)

func TestNewBoundOWASPCheckerBindsGate(t *testing.T) {
	control := authz.DialControl(authz.ClassPublic)
	gate, err := scanner.NewGuard(scanner.GuardConfig{
		Allow:       []string{"example.com"},
		DialControl: control,
	})
	if err != nil {
		t.Fatal(err)
	}
	checker := NewBoundOWASPChecker("http://example.com/", gate)
	if checker == nil {
		t.Fatal("nil checker")
	}
	if checker.Requester != gate {
		t.Error("checker.Requester is not the guard")
	}
	if checker.DialControl == nil {
		t.Fatal("checker.DialControl is nil; checker dial paths would bypass the gate decision")
	}
	// The bound control must actually refuse a loopback dial under the
	// public class (binding is functional, not just non-nil).
	if err := checker.DialControl("tcp", "127.0.0.1:1", nil); err == nil {
		t.Error("bound DialControl allowed a loopback dial under ClassPublic")
	}
}

func TestNewBoundOWASPCheckerNilGateSafe(t *testing.T) {
	checker := NewBoundOWASPChecker("http://example.com/", nil)
	if checker == nil {
		t.Fatal("nil checker for nil gate")
	}
	if checker.DialControl != nil {
		t.Error("nil gate must not invent a dial control")
	}
}
