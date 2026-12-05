package urlcheck

import (
	"context"
	"testing"
	"time"
)

func TestCheck_InvalidURL(t *testing.T) {
	res := Check(context.Background(), "::::")
	if res.Verdict != "INVALID" {
		t.Fatalf("expected INVALID, got %s", res.Verdict)
	}
}

func TestCheck_BrandLookalike(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	res := Check(ctx, "http://accounts-google.com.verify-login.xyz/signin")
	if res.Verdict != "RISKY" {
		t.Fatalf("expected RISKY, got %s score=%d", res.Verdict, res.RiskScore)
	}
	found := false
	for _, c := range res.Checks {
		if c.Name == "Brand look-alike" && c.Status == "fail" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected brand look-alike fail check")
	}
	if res.SimpleSummary == "" {
		t.Fatalf("expected simple summary")
	}
}

func TestCheck_Empty(t *testing.T) {
	res := Check(context.Background(), "   ")
	if res.Verdict != "INVALID" {
		t.Fatalf("expected INVALID, got %s", res.Verdict)
	}
}
