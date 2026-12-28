package dashboard

import (
	"os"
	"testing"
)

// TestMain isolates the whole dashboard test package from the operator's
// real ~/.sift state (authorization policy, admin unlock, audit trail,
// certificate store). Without this, tests depend on whatever the
// developer's machine happens to contain — e.g. an active admin unlock
// legitimately bypasses the run gate and broke
// TestStartRunRefusesUnsafeTargets on that machine only, while CI stayed
// green. Tests that need their own SIFT_HOME still override it with
// t.Setenv (restored to this temp home afterwards).
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "sift-dashboard-test-home-")
	if err != nil {
		panic(err)
	}
	if err := os.Setenv("SIFT_HOME", dir); err != nil {
		panic(err)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}
