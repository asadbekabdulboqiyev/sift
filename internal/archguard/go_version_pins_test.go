package archguard

// go_version_pins_test.go - the Go patch version is pinned in go.mod and in
// every Dockerfile builder. The container builds set GOTOOLCHAIN=local, so a
// builder older than the go directive is a hard build failure - and it only
// shows up in CI, after a push. That is exactly what happened when go.mod
// moved to 1.26.12 while all three Dockerfiles still said 1.26.11: the Docker
// and Trivy jobs went red. This ratchet makes the mismatch a local test
// failure instead.

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

var (
	goDirectiveRE = regexp.MustCompile(`(?m)^go (\d+\.\d+\.\d+)\r?$`)
	golangImageRE = regexp.MustCompile(`golang:(\d+\.\d+\.\d+)`)
)

// TestGoVersionPinsAgree: every golang builder image carries the same patch
// version as the go directive.
func TestGoVersionPinsAgree(t *testing.T) {
	root := repoRoot(t)
	gomod, err := os.ReadFile(filepath.Join(root, "go.mod")) // #nosec G304 -- repo file at a fixed path
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	m := goDirectiveRE.FindSubmatch(gomod)
	if m == nil {
		t.Fatal("go.mod has no patch-level go directive (e.g. 'go 1.26.12'); the pin is the point")
	}
	want := string(m[1])

	for _, name := range []string{"Dockerfile", "Dockerfile.master", "Dockerfile.worker"} {
		data, err := os.ReadFile(filepath.Join(root, name)) // #nosec G304 -- repo file at a fixed path
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		hits := golangImageRE.FindAllStringSubmatch(string(data), -1)
		if len(hits) == 0 {
			t.Errorf("%s has no golang builder image", name)
		}
		for _, h := range hits {
			if h[1] != want {
				t.Errorf("%s builds with Go %s, go.mod requires %s (GOTOOLCHAIN=local turns that into a hard build failure)",
					name, h[1], want)
			}
		}
	}
}
