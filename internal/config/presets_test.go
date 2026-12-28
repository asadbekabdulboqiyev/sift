package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPresetScenariosParse(t *testing.T) {
	dir := filepath.Join("..", "..", "examples", "presets")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read presets dir: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("no preset files found")
	}
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".yaml" {
			continue
		}
		t.Run(e.Name(), func(t *testing.T) {
			sc, err := Load(filepath.Join(dir, e.Name()))
			if err != nil {
				t.Fatalf("Load(%s): %v", e.Name(), err)
			}
			if sc.Name == "" {
				t.Fatalf("%s: scenario name is empty", e.Name())
			}
			if len(sc.Steps) == 0 {
				t.Fatalf("%s: scenario has no steps", e.Name())
			}
			if err := sc.Profile.Normalize(); err != nil {
				t.Fatalf("%s: profile normalize: %v", e.Name(), err)
			}
			if sc.SLA != nil {
				if err := sc.SLA.Normalize(); err != nil {
					t.Fatalf("%s: sla normalize: %v", e.Name(), err)
				}
			}
		})
	}
}
