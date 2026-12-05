package urlcheck

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCheckEarlyReturns(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	cases := []struct {
		name      string
		in        string
		wantVerd  string
		wantScore int
	}{
		{"empty", "", "INVALID", 100},
		{"spaces", "   ", "INVALID", 100},
		{"javascript_scheme", "javascript:alert(1)", "INVALID", 100},
		{"ftp_scheme", "ftp://example.com/file", "INVALID", 100},
		{"data_scheme", "data:text/html,hi", "INVALID", 100},
		{"file_scheme", "file:///etc/passwd", "INVALID", 100},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := Check(ctx, tc.in)
			if r.Verdict != tc.wantVerd {
				t.Fatalf("verdict=%s want %s (err=%s)", r.Verdict, tc.wantVerd, r.Error)
			}
			if r.RiskScore != tc.wantScore {
				t.Fatalf("score=%d want %d", r.RiskScore, tc.wantScore)
			}
			if len(r.Checks) == 0 {
				t.Fatalf("expected checks")
			}
		})
	}
}

func TestCheckLocalIPHostFast(t *testing.T) {
	// Uses local loopback + closed port; DNS/RDAP/HTTP fail fast.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	r := Check(ctx, "http://127.0.0.1:9/login")
	if r.Verdict == "INVALID" {
		t.Fatalf("should parse as valid URL, got INVALID: %s", r.Error)
	}
	if r.Host != "127.0.0.1" {
		t.Fatalf("host=%q", r.Host)
	}
	if r.RiskScore < 20 {
		t.Fatalf("expected risky score for http+ip+login, got %d", r.RiskScore)
	}
	// must include key checks
	has := map[string]bool{}
	for _, c := range r.Checks {
		has[c.Name] = true
	}
	for _, need := range []string{"HTTPS", "URL userinfo", "Host type", "Brand look-alike", "DNS resolution"} {
		if !has[need] {
			t.Fatalf("missing check %q", need)
		}
	}
}

func TestVerifySignedVerdictInvalidCases(t *testing.T) {
	key := filepath.Join(t.TempDir(), "key.pem")
	base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://example.com", Host: "example.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
	sv, err := SignResult(base, key)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("wrong_kind", func(t *testing.T) {
		bad := sv
		bad.Kind = "other"
		vr := VerifySignedVerdict(bad)
		if vr.OK || len(vr.Errors) == 0 {
			t.Fatalf("expected error, got %+v", vr)
		}
	})
	t.Run("missing_signature", func(t *testing.T) {
		bad := sv
		bad.Signature = ""
		vr := VerifySignedVerdict(bad)
		if vr.OK {
			t.Fatalf("expected fail")
		}
	})
	t.Run("bad_signature_hex", func(t *testing.T) {
		bad := sv
		bad.Signature = "zzzz"
		vr := VerifySignedVerdict(bad)
		if vr.OK {
			t.Fatalf("expected fail")
		}
	})
	t.Run("bad_pubkey_hex", func(t *testing.T) {
		bad := sv
		bad.PublicKeyHex = "not-hex"
		vr := VerifySignedVerdict(bad)
		if vr.OK {
			t.Fatalf("expected fail")
		}
	})
	t.Run("missing_url", func(t *testing.T) {
		bad := sv
		bad.NormalizedURL = ""
		vr := VerifySignedVerdict(bad)
		if vr.OK {
			t.Fatalf("expected fail")
		}
	})
	t.Run("missing_version", func(t *testing.T) {
		bad := sv
		bad.Version = ""
		vr := VerifySignedVerdict(bad)
		if vr.OK {
			t.Fatalf("expected fail")
		}
	})
	t.Run("missing_id", func(t *testing.T) {
		bad := sv
		bad.VerdictID = ""
		vr := VerifySignedVerdict(bad)
		if vr.OK {
			t.Fatalf("expected fail")
		}
	})
	t.Run("tampered_host", func(t *testing.T) {
		bad := sv
		bad.Host = "google.com"
		vr := VerifySignedVerdict(bad)
		if vr.OK {
			t.Fatalf("expected fail")
		}
	})
	t.Run("tampered_score", func(t *testing.T) {
		bad := sv
		bad.RiskScore = 1
		vr := VerifySignedVerdict(bad)
		if vr.OK {
			t.Fatalf("expected fail")
		}
	})
	t.Run("tampered_brand", func(t *testing.T) {
		bad := sv
		bad.ImpersonatedBrand = "Microsoft"
		vr := VerifySignedVerdict(bad)
		if vr.OK {
			t.Fatalf("expected fail")
		}
	})
	t.Run("truncated_signature", func(t *testing.T) {
		bad := sv
		bad.Signature = bad.Signature[:10]
		vr := VerifySignedVerdict(bad)
		if vr.OK {
			t.Fatalf("expected fail")
		}
	})
}

func TestIsPrivateIPMore(t *testing.T) {
	// extra cases to make behavior explicit
	cases := []string{"0.0.0.0", "224.0.0.1", "255.255.255.255", "198.18.0.1", "203.0.113.5"}
	for _, ipStr := range cases {
		ipStr := ipStr
		t.Run(ipStr, func(t *testing.T) {
			ip := net.ParseIP(ipStr)
			if ip == nil {
				t.Fatalf("parse %s", ipStr)
			}
			_ = isPrivateIP(ip) // ensure no panic
		})
	}
	_ = strings.TrimSpace
}
