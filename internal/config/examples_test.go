package config

// examples_test.go - the YAML files under examples/ are documentation people
// copy: a schema change that invalidates them is a broken guide, so they are
// loaded here on every test run.

import (
	"path/filepath"
	"testing"
)

func TestExampleScenariosLoad(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("..", "..", "examples", "*.yaml"))
	if err != nil {
		t.Fatalf("glob examples: %v", err)
	}
	if len(paths) == 0 {
		t.Fatal("no example YAML files found; the guide would silently disappear")
	}
	for _, path := range paths {
		path := path
		t.Run(filepath.Base(path), func(t *testing.T) {
			if _, err := Load(path); err != nil {
				t.Fatalf("example does not load: %v", err)
			}
		})
	}
}
