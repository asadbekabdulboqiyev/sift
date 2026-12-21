package license

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

// signed returns a license for pub/priv and its raw JSON.
func signed(t *testing.T, mutate func(*License)) (*License, ed25519.PublicKey, []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	l := &License{
		Format:    Format,
		LicenseID: "LIC-2026-001",
		Tenant:    "Bank A",
		Plan:      "enterprise",
		Features:  []string{"shield", "iso8583", "quorum", "cbu-uz"},
		IssuedAt:  "2026-01-01T00:00:00Z",
		NotAfter:  "2027-01-01T00:00:00Z",
		MaxRPS:    500000,
		PublicKey: hex.EncodeToString(pub),
	}
	if mutate != nil {
		mutate(l)
	}
	l.Signature = hex.EncodeToString(ed25519.Sign(priv, Message(l)))
	raw, err := json.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	return l, pub, raw
}

func TestVerifyGoodLicense(t *testing.T) {
	l, pub, raw := signed(t, nil)
	if err := Verify(l, []ed25519.PublicKey{pub}, now); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	st := Check(raw, []ed25519.PublicKey{pub}, now)
	if !st.Present || !st.Valid || !st.Trusted || st.Reason != "" {
		t.Fatalf("status = %+v", st)
	}
	if st.Tenant != "Bank A" || st.Plan != "enterprise" || st.DaysLeft != 10 {
		t.Fatalf("status = %+v", st)
	}
	for _, f := range []Feature{FeatureISO8583, FeatureShield, FeatureQuorum, FeatureCBUUZ} {
		if !st.Enabled(f) {
			t.Errorf("%s is not enabled", f)
		}
	}
	if st.Enabled(FeatureSSO) {
		t.Error("sso is enabled without being licensed")
	}
}

func TestVerifyRejectsTampering(t *testing.T) {
	cases := map[string]func(*License){
		"tenant":     func(l *License) { l.Tenant = "Bank B" },
		"plan":       func(l *License) { l.Plan = "free" },
		"features":   func(l *License) { l.Features = append(l.Features, "sso") },
		"max rps":    func(l *License) { l.MaxRPS = 1 },
		"not after":  func(l *License) { l.NotAfter = "2037-01-01T00:00:00Z" },
		"license id": func(l *License) { l.LicenseID = "LIC-OTHER" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			l, pub, _ := signed(t, nil)
			// Re-marshal a mutated copy without re-signing: the signature is
			// over the original bytes.
			mutate(l)
			raw, err := json.Marshal(l)
			if err != nil {
				t.Fatal(err)
			}
			st := Check(raw, []ed25519.PublicKey{pub}, now)
			if st.Valid {
				t.Fatalf("tampered %s verified: %+v", name, st)
			}
			if !strings.Contains(st.Reason, "signature") {
				t.Fatalf("reason = %q, want a signature failure", st.Reason)
			}
		})
	}
}

func TestVerifyRejectsUntrustedKey(t *testing.T) {
	l, _, raw := signed(t, nil)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := Verify(l, []ed25519.PublicKey{other}, now); !errors.Is(err, ErrNoTrustedKey) {
		t.Fatalf("err = %v, want ErrNoTrustedKey", err)
	}
	if err := Verify(l, nil, now); !errors.Is(err, ErrNoTrustedKey) {
		t.Fatalf("err = %v, want ErrNoTrustedKey with no pinned key", err)
	}
	st := Check(raw, nil, now)
	if st.Valid || !strings.Contains(st.Reason, "trusted") {
		t.Fatalf("status = %+v", st)
	}
}

func TestVerifyValidityWindow(t *testing.T) {
	l, pub, _ := signed(t, func(l *License) {
		l.NotBefore = "2026-06-01T00:00:00Z"
		l.NotAfter = "2027-01-01T00:00:00Z"
	})
	if err := Verify(l, []ed25519.PublicKey{pub}, now.AddDate(-1, 0, 0)); !errors.Is(err, ErrNotYetValid) {
		t.Fatalf("early err = %v, want ErrNotYetValid", err)
	}
	if err := Verify(l, []ed25519.PublicKey{pub}, now.AddDate(2, 0, 0)); !errors.Is(err, ErrExpired) {
		t.Fatalf("late err = %v, want ErrExpired", err)
	}
}

func TestParseRejectsBadDocuments(t *testing.T) {
	_, _, raw := signed(t, nil)
	var good map[string]any
	if err := json.Unmarshal(raw, &good); err != nil {
		t.Fatal(err)
	}
	clone := func(mutate func(map[string]any)) []byte {
		m := map[string]any{}
		for k, v := range good {
			m[k] = v
		}
		mutate(m)
		out, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	cases := map[string][]byte{
		"not json":        []byte("hello"),
		"wrong format":    clone(func(m map[string]any) { m["format"] = "sift-license/v2" }),
		"unknown field":   clone(func(m map[string]any) { m["admin"] = true }),
		"missing tenant":  clone(func(m map[string]any) { delete(m, "tenant") }),
		"bad key":         clone(func(m map[string]any) { m["public_key"] = "zz" }),
		"bad signature":   clone(func(m map[string]any) { m["signature"] = "00" }),
		"unknown feature": clone(func(m map[string]any) { m["features"] = []string{"time-travel"} }),
		"bad date":        clone(func(m map[string]any) { m["not_after"] = "tomorrow" }),
	}
	for name, doc := range cases {
		if _, err := Parse(doc); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestFeatureOrderDoesNotMatter(t *testing.T) {
	// The message covers the sorted feature list, so a re-ordered document
	// (same signature) still verifies.
	l, pub, raw := signed(t, nil)
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m["features"] = []string{"cbu-uz", "quorum", "iso8583", "shield"}
	reordered, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(l, []ed25519.PublicKey{pub}, now); err != nil {
		t.Fatal(err)
	}
	if st := Check(reordered, []ed25519.PublicKey{pub}, now); !st.Valid {
		t.Fatalf("reordered features did not verify: %+v", st)
	}
}

func TestActivateAndStatus(t *testing.T) {
	home := t.TempDir()
	t.Setenv("SIFT_HOME", home)
	t.Setenv(EnvPublicKey, "")
	l, pub, raw := signed(t, nil)
	t.Setenv(EnvPublicKey, hex.EncodeToString(pub))

	// No license yet.
	st, err := StatusNow(now)
	if err != nil {
		t.Fatal(err)
	}
	if st.Present || st.Valid {
		t.Fatalf("status with no license = %+v", st)
	}

	src := filepath.Join(t.TempDir(), "sift.lic")
	if err := os.WriteFile(src, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	dst, err := Activate(src, []ed25519.PublicKey{pub}, DefaultDir(), now)
	if err != nil {
		t.Fatalf("Activate: %v", err)
	}
	if dst != DefaultPath() {
		t.Fatalf("activated to %s, want %s", dst, DefaultPath())
	}
	// POSIX mode bits only: Windows reports 0666 whatever was written.
	if info, err := os.Stat(dst); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Fatalf("license file mode = %v, %v", info.Mode(), err)
	}
	st, err = StatusNow(now)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Valid || st.Source != "file" || st.LicenseID != l.LicenseID {
		t.Fatalf("status after activation = %+v", st)
	}

	// Activation refuses an untrusted key and leaves the active file alone.
	other, _, otherRaw := signed(t, nil)
	otherSrc := filepath.Join(t.TempDir(), "other.lic")
	if err := os.WriteFile(otherSrc, otherRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Activate(otherSrc, []ed25519.PublicKey{pub}, DefaultDir(), now); !errors.Is(err, ErrNoTrustedKey) {
		t.Fatalf("untrusted Activate err = %v", err)
	}
	_ = other
	active, _ := os.ReadFile(DefaultPath())
	if string(active) != string(raw) {
		t.Fatal("a refused activation overwrote the active license")
	}

	// Environment license wins over the file.
	t.Setenv(EnvLicense, string(otherRaw))
	st, err = StatusNow(now)
	if err != nil || st.Source != "env" || st.Valid {
		t.Fatalf("env status = %+v, %v (the other key is not pinned)", st, err)
	}
}

func TestParseTrustedKeys(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	h := hex.EncodeToString(pub)
	for name, doc := range map[string]string{
		"array":  `["` + h + `"]`,
		"object": `{"keys":["` + h + `"]}`,
		"lines":  "# comment\n" + h + "\n",
	} {
		keys, err := ParseTrustedKeys([]byte(doc))
		if err != nil || len(keys) != 1 || !keys[0].Equal(pub) {
			t.Errorf("%s: keys=%v err=%v", name, keys, err)
		}
	}
	if _, err := ParseTrustedKeys([]byte(`["not-a-key"]`)); err == nil {
		t.Error("a malformed key was accepted")
	}
}

func TestTrustedFromEnv(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	t.Setenv(EnvPublicKey, hex.EncodeToString(pub)+","+hex.EncodeToString(other))
	keys, err := TrustedFromEnv()
	if err != nil || len(keys) != 2 {
		t.Fatalf("keys=%v err=%v", keys, err)
	}
	t.Setenv(EnvPublicKey, "zz")
	if _, err := TrustedFromEnv(); !errors.Is(err, ErrEnvKey) {
		t.Fatalf("err = %v, want ErrEnvKey", err)
	}
}
