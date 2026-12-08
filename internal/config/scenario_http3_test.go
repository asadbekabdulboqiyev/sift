package config

import (
	"strings"
	"testing"
)

func TestNormalizeHTTP3Step(t *testing.T) {
	sc := &Scenario{Steps: []Step{{Name: "h3", Type: "http3", URL: "https://127.0.0.1:8443/path"}}}
	if err := sc.Normalize(); err != nil {
		t.Fatalf("https http3 step: %v", err)
	}
	if sc.Steps[0].Type != "http3" {
		t.Fatalf("type = %q, want http3", sc.Steps[0].Type)
	}

	bare := &Scenario{Steps: []Step{{Name: "h3", Type: "http3", URL: "127.0.0.1:8443/path"}}}
	if err := bare.Normalize(); err != nil {
		t.Fatalf("bare host http3 step: %v", err)
	}
	if !strings.HasPrefix(bare.Steps[0].URL, "https://") {
		t.Fatalf("bare host defaulted to %q, want https://", bare.Steps[0].URL)
	}

	plain := &Scenario{Steps: []Step{{Name: "h3", Type: "http3", URL: "http://127.0.0.1:8443/path"}}}
	if err := plain.Normalize(); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("http:// http3 step err = %v, want https-required error", err)
	}
}
