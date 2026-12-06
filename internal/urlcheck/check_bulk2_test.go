package urlcheck

import (
	"net"
	"path/filepath"
	"testing"
)

func TestBulkPrivateIPs(t *testing.T) {
	t.Run("ip_1", func(t *testing.T) {
		ip := net.ParseIP("127.0.0.2")
		if ip == nil {
			t.Fatal("parse")
		}
		if got := isPrivateIP(ip); got != true {
			t.Fatalf("got %v want True", got)
		}
	})
	t.Run("ip_2", func(t *testing.T) {
		ip := net.ParseIP("127.1.2.3")
		if ip == nil {
			t.Fatal("parse")
		}
		if got := isPrivateIP(ip); got != true {
			t.Fatalf("got %v want True", got)
		}
	})
	t.Run("ip_3", func(t *testing.T) {
		ip := net.ParseIP("10.1.2.3")
		if ip == nil {
			t.Fatal("parse")
		}
		if got := isPrivateIP(ip); got != true {
			t.Fatalf("got %v want True", got)
		}
	})
	t.Run("ip_4", func(t *testing.T) {
		ip := net.ParseIP("10.9.0.1")
		if ip == nil {
			t.Fatal("parse")
		}
		if got := isPrivateIP(ip); got != true {
			t.Fatalf("got %v want True", got)
		}
	})
	t.Run("ip_5", func(t *testing.T) {
		ip := net.ParseIP("10.20.30.40")
		if ip == nil {
			t.Fatal("parse")
		}
		if got := isPrivateIP(ip); got != true {
			t.Fatalf("got %v want True", got)
		}
	})
	t.Run("ip_6", func(t *testing.T) {
		ip := net.ParseIP("172.16.5.5")
		if ip == nil {
			t.Fatal("parse")
		}
		if got := isPrivateIP(ip); got != true {
			t.Fatalf("got %v want True", got)
		}
	})
	t.Run("ip_7", func(t *testing.T) {
		ip := net.ParseIP("172.20.1.1")
		if ip == nil {
			t.Fatal("parse")
		}
		if got := isPrivateIP(ip); got != true {
			t.Fatalf("got %v want True", got)
		}
	})
	t.Run("ip_8", func(t *testing.T) {
		ip := net.ParseIP("172.30.1.1")
		if ip == nil {
			t.Fatal("parse")
		}
		if got := isPrivateIP(ip); got != true {
			t.Fatalf("got %v want True", got)
		}
	})
	t.Run("ip_9", func(t *testing.T) {
		ip := net.ParseIP("192.168.0.1")
		if ip == nil {
			t.Fatal("parse")
		}
		if got := isPrivateIP(ip); got != true {
			t.Fatalf("got %v want True", got)
		}
	})
	t.Run("ip_10", func(t *testing.T) {
		ip := net.ParseIP("192.168.100.200")
		if ip == nil {
			t.Fatal("parse")
		}
		if got := isPrivateIP(ip); got != true {
			t.Fatalf("got %v want True", got)
		}
	})
	t.Run("ip_11", func(t *testing.T) {
		ip := net.ParseIP("169.254.10.20")
		if ip == nil {
			t.Fatal("parse")
		}
		if got := isPrivateIP(ip); got != true {
			t.Fatalf("got %v want True", got)
		}
	})
	t.Run("ip_12", func(t *testing.T) {
		ip := net.ParseIP("::1")
		if ip == nil {
			t.Fatal("parse")
		}
		if got := isPrivateIP(ip); got != true {
			t.Fatalf("got %v want True", got)
		}
	})
	t.Run("ip_13", func(t *testing.T) {
		ip := net.ParseIP("fc00::abcd")
		if ip == nil {
			t.Fatal("parse")
		}
		if got := isPrivateIP(ip); got != true {
			t.Fatalf("got %v want True", got)
		}
	})
	t.Run("ip_14", func(t *testing.T) {
		ip := net.ParseIP("fd12::1")
		if ip == nil {
			t.Fatal("parse")
		}
		if got := isPrivateIP(ip); got != true {
			t.Fatalf("got %v want True", got)
		}
	})
	t.Run("ip_15", func(t *testing.T) {
		ip := net.ParseIP("fe80::abcd")
		if ip == nil {
			t.Fatal("parse")
		}
		if got := isPrivateIP(ip); got != true {
			t.Fatalf("got %v want True", got)
		}
	})
	t.Run("ip_16", func(t *testing.T) {
		ip := net.ParseIP("8.8.4.4")
		if ip == nil {
			t.Fatal("parse")
		}
		if got := isPrivateIP(ip); got != false {
			t.Fatalf("got %v want False", got)
		}
	})
	t.Run("ip_17", func(t *testing.T) {
		ip := net.ParseIP("9.9.9.9")
		if ip == nil {
			t.Fatal("parse")
		}
		if got := isPrivateIP(ip); got != false {
			t.Fatalf("got %v want False", got)
		}
	})
	t.Run("ip_18", func(t *testing.T) {
		ip := net.ParseIP("208.67.222.222")
		if ip == nil {
			t.Fatal("parse")
		}
		if got := isPrivateIP(ip); got != false {
			t.Fatalf("got %v want False", got)
		}
	})
	t.Run("ip_19", func(t *testing.T) {
		ip := net.ParseIP("1.0.0.1")
		if ip == nil {
			t.Fatal("parse")
		}
		if got := isPrivateIP(ip); got != false {
			t.Fatalf("got %v want False", got)
		}
	})
	t.Run("ip_20", func(t *testing.T) {
		ip := net.ParseIP("93.184.216.34")
		if ip == nil {
			t.Fatal("parse")
		}
		if got := isPrivateIP(ip); got != false {
			t.Fatalf("got %v want False", got)
		}
	})
	t.Run("ip_21", func(t *testing.T) {
		ip := net.ParseIP("172.15.255.255")
		if ip == nil {
			t.Fatal("parse")
		}
		if got := isPrivateIP(ip); got != false {
			t.Fatalf("got %v want False", got)
		}
	})
	t.Run("ip_22", func(t *testing.T) {
		ip := net.ParseIP("172.32.0.0")
		if ip == nil {
			t.Fatal("parse")
		}
		if got := isPrivateIP(ip); got != false {
			t.Fatalf("got %v want False", got)
		}
	})
	t.Run("ip_23", func(t *testing.T) {
		ip := net.ParseIP("192.167.1.1")
		if ip == nil {
			t.Fatal("parse")
		}
		if got := isPrivateIP(ip); got != false {
			t.Fatalf("got %v want False", got)
		}
	})
	t.Run("ip_24", func(t *testing.T) {
		ip := net.ParseIP("192.169.1.1")
		if ip == nil {
			t.Fatal("parse")
		}
		if got := isPrivateIP(ip); got != false {
			t.Fatalf("got %v want False", got)
		}
	})
	t.Run("ip_25", func(t *testing.T) {
		ip := net.ParseIP("11.0.0.1")
		if ip == nil {
			t.Fatal("parse")
		}
		if got := isPrivateIP(ip); got != false {
			t.Fatalf("got %v want False", got)
		}
	})
	t.Run("ip_26", func(t *testing.T) {
		ip := net.ParseIP("100.63.255.255")
		if ip == nil {
			t.Fatal("parse")
		}
		if got := isPrivateIP(ip); got != false {
			t.Fatalf("got %v want False", got)
		}
	})
	t.Run("ip_27", func(t *testing.T) {
		ip := net.ParseIP("100.100.100.100")
		if ip == nil {
			t.Fatal("parse")
		}
		if got := isPrivateIP(ip); got != false {
			t.Fatalf("got %v want False", got)
		}
	})
	t.Run("ip_28", func(t *testing.T) {
		ip := net.ParseIP("169.255.0.1")
		if ip == nil {
			t.Fatal("parse")
		}
		if got := isPrivateIP(ip); got != false {
			t.Fatalf("got %v want False", got)
		}
	})
	t.Run("ip_29", func(t *testing.T) {
		ip := net.ParseIP("2606:4700:4700::1111")
		if ip == nil {
			t.Fatal("parse")
		}
		if got := isPrivateIP(ip); got != false {
			t.Fatalf("got %v want False", got)
		}
	})
	t.Run("ip_30", func(t *testing.T) {
		ip := net.ParseIP("2001:db8::1")
		if ip == nil {
			t.Fatal("parse")
		}
		if got := isPrivateIP(ip); got != false {
			t.Fatalf("got %v want False", got)
		}
	})
}

func TestBulkConfusable(t *testing.T) {
	t.Run("conf_1", func(t *testing.T) {
		if got := hasConfusableChars("google.com"); got != false {
			t.Fatalf("got %v want False", got)
		}
	})
	t.Run("conf_2", func(t *testing.T) {
		if got := hasConfusableChars("paypal.com"); got != false {
			t.Fatalf("got %v want False", got)
		}
	})
	t.Run("conf_3", func(t *testing.T) {
		if got := hasConfusableChars("microsoft.com"); got != false {
			t.Fatalf("got %v want False", got)
		}
	})
	t.Run("conf_4", func(t *testing.T) {
		if got := hasConfusableChars("apple.com"); got != false {
			t.Fatalf("got %v want False", got)
		}
	})
	t.Run("conf_5", func(t *testing.T) {
		if got := hasConfusableChars("amazon.com"); got != false {
			t.Fatalf("got %v want False", got)
		}
	})
	t.Run("conf_6", func(t *testing.T) {
		if got := hasConfusableChars("github.com"); got != false {
			t.Fatalf("got %v want False", got)
		}
	})
	t.Run("conf_7", func(t *testing.T) {
		if got := hasConfusableChars("example.com"); got != false {
			t.Fatalf("got %v want False", got)
		}
	})
	t.Run("conf_8", func(t *testing.T) {
		if got := hasConfusableChars("sift.dev"); got != false {
			t.Fatalf("got %v want False", got)
		}
	})
	t.Run("conf_9", func(t *testing.T) {
		if got := hasConfusableChars("bank.uz"); got != false {
			t.Fatalf("got %v want False", got)
		}
	})
	t.Run("conf_10", func(t *testing.T) {
		if got := hasConfusableChars("my-site.org"); got != false {
			t.Fatalf("got %v want False", got)
		}
	})
	t.Run("conf_11", func(t *testing.T) {
		if got := hasConfusableChars("g\u043e\u043egle.com"); got != true {
			t.Fatalf("got %v want True", got)
		}
	})
	t.Run("conf_12", func(t *testing.T) {
		if got := hasConfusableChars("\u0440\u0430ypal.com"); got != true {
			t.Fatalf("got %v want True", got)
		}
	})
	t.Run("conf_13", func(t *testing.T) {
		if got := hasConfusableChars("micros\u043eft.com"); got != true {
			t.Fatalf("got %v want True", got)
		}
	})
	t.Run("conf_14", func(t *testing.T) {
		if got := hasConfusableChars("\u0430\u0440\u0440le.com"); got != true {
			t.Fatalf("got %v want True", got)
		}
	})
	t.Run("conf_15", func(t *testing.T) {
		if got := hasConfusableChars("\u0430mazon.com"); got != true {
			t.Fatalf("got %v want True", got)
		}
	})
	t.Run("conf_16", func(t *testing.T) {
		if got := hasConfusableChars("googl\u0435.com"); got != true {
			t.Fatalf("got %v want True", got)
		}
	})
	t.Run("conf_17", func(t *testing.T) {
		if got := hasConfusableChars("payp\u0430l.com"); got != true {
			t.Fatalf("got %v want True", got)
		}
	})
	t.Run("conf_18", func(t *testing.T) {
		if got := hasConfusableChars("g\u0456thub.com"); got != true {
			t.Fatalf("got %v want True", got)
		}
	})
	t.Run("conf_19", func(t *testing.T) {
		if got := hasConfusableChars("yo\u043etube.com"); got != true {
			t.Fatalf("got %v want True", got)
		}
	})
	t.Run("conf_20", func(t *testing.T) {
		if got := hasConfusableChars("f\u0430cebook.com"); got != true {
			t.Fatalf("got %v want True", got)
		}
	})
	t.Run("conf_21", func(t *testing.T) {
		if got := hasConfusableChars("normal-name.com"); got != false {
			t.Fatalf("got %v want False", got)
		}
	})
	t.Run("conf_22", func(t *testing.T) {
		if got := hasConfusableChars("test123.io"); got != false {
			t.Fatalf("got %v want False", got)
		}
	})
	t.Run("conf_23", func(t *testing.T) {
		if got := hasConfusableChars("hello-world.dev"); got != false {
			t.Fatalf("got %v want False", got)
		}
	})
	t.Run("conf_24", func(t *testing.T) {
		if got := hasConfusableChars("cdn.service.net"); got != false {
			t.Fatalf("got %v want False", got)
		}
	})
	t.Run("conf_25", func(t *testing.T) {
		if got := hasConfusableChars("api.v2.example.com"); got != false {
			t.Fatalf("got %v want False", got)
		}
	})
}

func TestBulkUniqueStrings(t *testing.T) {
	t.Run("uniq_1", func(t *testing.T) {
		got := uniqueStrings([]string{"a", "a", "a"})
		want := []string{"a"}
		if len(got) != len(want) {
			t.Fatalf("len %d want %d", len(got), len(want))
		}
		for idx := range got {
			if got[idx] != want[idx] {
				t.Fatalf("%v", got)
			}
		}
	})
	t.Run("uniq_2", func(t *testing.T) {
		got := uniqueStrings([]string{"a", "b", "a"})
		want := []string{"a", "b"}
		if len(got) != len(want) {
			t.Fatalf("len %d want %d", len(got), len(want))
		}
		for idx := range got {
			if got[idx] != want[idx] {
				t.Fatalf("%v", got)
			}
		}
	})
	t.Run("uniq_3", func(t *testing.T) {
		got := uniqueStrings([]string{"A", "b", "a"})
		want := []string{"A", "b"}
		if len(got) != len(want) {
			t.Fatalf("len %d want %d", len(got), len(want))
		}
		for idx := range got {
			if got[idx] != want[idx] {
				t.Fatalf("%v", got)
			}
		}
	})
	t.Run("uniq_4", func(t *testing.T) {
		got := uniqueStrings([]string{"", "a", "", "b"})
		want := []string{"a", "b"}
		if len(got) != len(want) {
			t.Fatalf("len %d want %d", len(got), len(want))
		}
		for idx := range got {
			if got[idx] != want[idx] {
				t.Fatalf("%v", got)
			}
		}
	})
	t.Run("uniq_5", func(t *testing.T) {
		got := uniqueStrings([]string{"  x  ", "x"})
		want := []string{"x"}
		if len(got) != len(want) {
			t.Fatalf("len %d want %d", len(got), len(want))
		}
		for idx := range got {
			if got[idx] != want[idx] {
				t.Fatalf("%v", got)
			}
		}
	})
	t.Run("uniq_6", func(t *testing.T) {
		got := uniqueStrings([]string{"one", "two", "three"})
		want := []string{"one", "two", "three"}
		if len(got) != len(want) {
			t.Fatalf("len %d want %d", len(got), len(want))
		}
		for idx := range got {
			if got[idx] != want[idx] {
				t.Fatalf("%v", got)
			}
		}
	})
	t.Run("uniq_7", func(t *testing.T) {
		got := uniqueStrings([]string{"same", "SAME", "Same"})
		want := []string{"same"}
		if len(got) != len(want) {
			t.Fatalf("len %d want %d", len(got), len(want))
		}
		for idx := range got {
			if got[idx] != want[idx] {
				t.Fatalf("%v", got)
			}
		}
	})
	t.Run("uniq_8", func(t *testing.T) {
		got := uniqueStrings([]string{"http", "https", "http"})
		want := []string{"http", "https"}
		if len(got) != len(want) {
			t.Fatalf("len %d want %d", len(got), len(want))
		}
		for idx := range got {
			if got[idx] != want[idx] {
				t.Fatalf("%v", got)
			}
		}
	})
	t.Run("uniq_9", func(t *testing.T) {
		got := uniqueStrings([]string{"login", "verify", "login", "verify"})
		want := []string{"login", "verify"}
		if len(got) != len(want) {
			t.Fatalf("len %d want %d", len(got), len(want))
		}
		for idx := range got {
			if got[idx] != want[idx] {
				t.Fatalf("%v", got)
			}
		}
	})
	t.Run("uniq_10", func(t *testing.T) {
		got := uniqueStrings([]string{"a", "b", "c", "d", "e", "f"})
		want := []string{"a", "b", "c", "d", "e", "f"}
		if len(got) != len(want) {
			t.Fatalf("len %d want %d", len(got), len(want))
		}
		for idx := range got {
			if got[idx] != want[idx] {
				t.Fatalf("%v", got)
			}
		}
	})
}

func TestBulkVerdictVerifyMissingFields(t *testing.T) {
	t.Run("missing_0", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.Signature = ""
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatal("expected fail")
		}
	})
	t.Run("missing_1", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.PublicKeyHex = ""
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatal("expected fail")
		}
	})
	t.Run("missing_2", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.Kind = "bad"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatal("expected fail")
		}
	})
	t.Run("missing_3", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.VerdictID = ""
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatal("expected fail")
		}
	})
	t.Run("missing_4", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.NormalizedURL = ""
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatal("expected fail")
		}
	})
	t.Run("missing_5", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.Signature = ""
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatal("expected fail")
		}
	})
	t.Run("missing_6", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.PublicKeyHex = ""
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatal("expected fail")
		}
	})
	t.Run("missing_7", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.Kind = "bad"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatal("expected fail")
		}
	})
	t.Run("missing_8", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.VerdictID = ""
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatal("expected fail")
		}
	})
	t.Run("missing_9", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.NormalizedURL = ""
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatal("expected fail")
		}
	})
	t.Run("missing_10", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.Signature = ""
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatal("expected fail")
		}
	})
	t.Run("missing_11", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.PublicKeyHex = ""
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatal("expected fail")
		}
	})
	t.Run("missing_12", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.Kind = "bad"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatal("expected fail")
		}
	})
	t.Run("missing_13", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.VerdictID = ""
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatal("expected fail")
		}
	})
	t.Run("missing_14", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.NormalizedURL = ""
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatal("expected fail")
		}
	})
	t.Run("missing_15", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.Signature = ""
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatal("expected fail")
		}
	})
	t.Run("missing_16", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.PublicKeyHex = ""
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatal("expected fail")
		}
	})
	t.Run("missing_17", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.Kind = "bad"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatal("expected fail")
		}
	})
	t.Run("missing_18", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.VerdictID = ""
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatal("expected fail")
		}
	})
	t.Run("missing_19", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.NormalizedURL = ""
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatal("expected fail")
		}
	})
}
