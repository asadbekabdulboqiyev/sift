package support

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

var fixed = time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)

// -----------------------------------------------------------------------------
// Watchdog
// -----------------------------------------------------------------------------

func TestBackoffDoublesAndCaps(t *testing.T) {
	s := NewSupervisor(Policy{MinBackoff: time.Second, MaxBackoff: 8 * time.Second, MaxRestarts: 10}, func() time.Time { return fixed })
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 8 * time.Second}
	for i, w := range want {
		if got := s.Backoff(i); got != w {
			t.Errorf("Backoff(%d) = %s, want %s", i, got, w)
		}
	}
}

func TestObserveRestartCycle(t *testing.T) {
	now := fixed
	s := NewSupervisor(Policy{MinBackoff: time.Second, MaxBackoff: time.Minute, MaxRestarts: 2, HeartbeatTimeout: 5 * time.Second},
		func() time.Time { return now })
	var flushed []string
	s.SetFlushHook(func(name string) error { flushed = append(flushed, name); return nil })

	// A healthy process resets everything.
	if ev := s.Observe("dashboard", true, now); ev.Action != "healthy" {
		t.Fatalf("healthy = %+v", ev)
	}
	// Dead: restart with the first backoff.
	ev := s.Observe("dashboard", false, time.Time{})
	if ev.Action != "restart" || ev.Restarts != 1 || ev.BackoffMS != 1000 {
		t.Fatalf("first restart = %+v", ev)
	}
	if len(flushed) != 1 || flushed[0] != "dashboard" {
		t.Fatalf("flush = %v", flushed)
	}
	// Immediately again: wait, no restart, no flush.
	ev = s.Observe("dashboard", false, time.Time{})
	if ev.Action != "wait" || ev.BackoffMS == 0 {
		t.Fatalf("wait = %+v", ev)
	}
	if len(flushed) != 1 {
		t.Fatalf("a waiting observation flushed: %v", flushed)
	}
	// After the backoff: the second restart uses twice the delay.
	now = now.Add(time.Second)
	ev = s.Observe("dashboard", false, time.Time{})
	if ev.Action != "restart" || ev.Restarts != 2 || ev.BackoffMS != 2000 {
		t.Fatalf("second restart = %+v", ev)
	}
	// After that the budget is spent: give up, no restart.
	now = now.Add(4 * time.Second)
	ev = s.Observe("dashboard", false, time.Time{})
	if ev.Action != "give-up" {
		t.Fatalf("give-up = %+v", ev)
	}
	if len(flushed) != 2 {
		t.Fatalf("give-up flushed: %v", flushed)
	}
	if got := len(s.Events()); got != 3 { // restart, restart, give-up
		t.Fatalf("events = %d: %+v", got, s.Events())
	}
}

func TestObserveFlushFailureCancelsRestart(t *testing.T) {
	s := NewSupervisor(DefaultPolicy(), func() time.Time { return fixed })
	s.SetFlushHook(func(string) error { return os.ErrPermission })
	ev := s.Observe("worker", false, time.Time{})
	if ev.Action != "flush-failed" {
		t.Fatalf("action = %s, want flush-failed", ev.Action)
	}
	if s.Restarts("worker") != 0 {
		t.Fatal("a failed flush still counted a restart")
	}
}

func TestHeartbeatTimeout(t *testing.T) {
	s := NewSupervisor(Policy{HeartbeatTimeout: 5 * time.Second, MinBackoff: time.Second, MaxRestarts: 3}, func() time.Time { return fixed })
	ev := s.Observe("master", true, fixed.Add(-time.Minute))
	if ev.Action != "restart" || !strings.Contains(ev.Reason, "heartbeat") {
		t.Fatalf("stale heartbeat = %+v", ev)
	}
}

// -----------------------------------------------------------------------------
// Diagnose
// -----------------------------------------------------------------------------

func TestDiagnoseFileDescriptors(t *testing.T) {
	ds := Diagnose(Input{
		ErrorLog: []string{"2026-12-21 ERROR accept: too many open files"},
		Limits:   Limits{NoFileSoft: 256, NoFileHard: 65536},
		Now:      fixed,
	})
	if len(ds) != 1 || ds[0].ID != "fd-exhaustion" || ds[0].Severity != "critical" {
		t.Fatalf("diagnoses = %+v", ds)
	}
	if !strings.Contains(ds[0].Advice, "ulimit -n 65536") || ds[0].Repairable {
		t.Fatalf("advice = %q, repairable = %v", ds[0].Advice, ds[0].Repairable)
	}
}

func TestDiagnoseAndRepairLocalState(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "certificate-key.pem")
	if err := os.WriteFile(key, []byte("-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(dir, "sift.pid")
	if err := os.WriteFile(lock, []byte("999999"), 0o644); err != nil {
		t.Fatal(err)
	}
	corrupt := filepath.Join(dir, "state.json")
	if err := os.WriteFile(corrupt, []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	in := Input{
		Files: []FileFact{
			{Path: key, Mode: 0o644, Content: []byte("x")},
			{Path: lock, Mode: 0o644, ModTime: fixed, Content: []byte("999999")},
			{Path: corrupt, Mode: 0o644, Content: []byte("{not json")},
		},
		Now:      fixed,
		PIDAlive: func(int) bool { return false },
	}
	ds := Diagnose(in)
	ids := map[string]Diagnosis{}
	for _, d := range ds {
		ids[d.ID] = d
	}
	for _, want := range []string{"key-permission-drift", "stale-lock", "corrupt-state"} {
		if _, ok := ids[want]; !ok {
			t.Errorf("missing diagnosis %s (got %v)", want, ds)
		}
	}
	out := AutoRepair(ds)
	if len(out) != 3 {
		t.Fatalf("repairs = %+v", out)
	}
	for _, o := range out {
		if !o.OK {
			t.Errorf("repair %s failed: %s", o.ID, o.Error)
		}
	}
	// POSIX mode bits only: Windows reports 0666 whatever was written.
	if info, err := os.Stat(key); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Fatalf("key mode = %v, %v", info.Mode(), err)
	}
	if _, err := os.Stat(lock); !os.IsNotExist(err) {
		t.Fatal("stale lock was not removed")
	}
	if _, err := os.Stat(corrupt); !os.IsNotExist(err) {
		t.Fatal("corrupt state was not quarantined")
	}
	matches, _ := filepath.Glob(corrupt + ".corrupt-*")
	if len(matches) != 1 {
		t.Fatalf("quarantine files = %v", matches)
	}
}

func TestDiagnoseBPFAdvice(t *testing.T) {
	ds := Diagnose(Input{
		ErrorLog: []string{"2026-12-21 load eBPF: operation not permitted attaching bpf probe"},
		Limits:   Limits{CapBPF: false},
		Now:      fixed,
	})
	if len(ds) != 1 || ds[0].ID != "bpf-capability" {
		t.Fatalf("diagnoses = %+v", ds)
	}
	for _, want := range []string{"setcap cap_bpf", "LimitMEMLOCK", "EBPF: FALLBACK"} {
		if !strings.Contains(ds[0].Advice, want) {
			t.Errorf("advice is missing %q:\n%s", want, ds[0].Advice)
		}
	}
}

func TestDiagnoseClean(t *testing.T) {
	if ds := Diagnose(Input{Now: fixed, Limits: Limits{NoFileSoft: 65536, CapBPF: true}}); len(ds) != 0 {
		t.Fatalf("a clean host produced %+v", ds)
	}
}

// -----------------------------------------------------------------------------
// Bundle
// -----------------------------------------------------------------------------

// readBundle unpacks a gzipped tar into name -> content.
func readBundle(t *testing.T, raw []byte) map[string]string {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	out := map[string]string{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		content, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		out[hdr.Name] = string(content)
	}
}

func TestBundleNeverLeaksSecrets(t *testing.T) {
	// The fixtures are assembled at run time on purpose: they must look like
	// secrets to the scrubber, but a literal credential committed to the tree
	// would trip external secret scanners on every scan, forever (history
	// cannot be cleaned without a rewrite).
	suffix := fmt.Sprintf("%08x", crc32.ChecksumIEEE([]byte("sift support bundle")))
	keyBody := base64.StdEncoding.EncodeToString([]byte("bundle fixture, not a key: " + suffix))
	bearer := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`)) + ".payload." + suffix
	password := "hunter" + suffix[:2]
	apiKey := "sk_" + "live_" + suffix
	token := "abc123" + suffix
	email := "customer" + "@" + "bank.uz"
	pan := "4111 1111 1111 1111"
	hexKey := strings.Repeat("ab", 64)

	fixtures := []struct {
		name, content, needle, leak string
	}{
		{"private-key", "-----BEGIN " + "PRIVATE KEY-----\n" + keyBody + "\n-----END " + "PRIVATE KEY-----", keyBody, "private key material"},
		{"bearer", "Authorization: Bearer " + bearer, bearer, "bearer token"},
		{"password", "pass" + `word = "` + password + `"`, password, "password"},
		{"api-key", "api" + "_key: " + apiKey, apiKey, "api key"},
		{"token-json", fmt.Sprintf("{%q:%q}", "token", token), token, "token"},
		{"email", "contact " + email, email, "email"},
		{"pan", "card " + pan + " used", pan, "card number"},
		{"hex-key", hexKey, hexKey, "hex key"},
	}

	var files []BundleFile
	for _, f := range fixtures {
		files = append(files, BundleFile{Name: "logs/" + f.name + ".log", Content: []byte("line one\n" + f.content + "\nline two\n")})
	}
	files = append(files, BundleFile{Name: "logs/plain.log", Content: []byte("all good: 200 requests in 3s\n")})

	var buf bytes.Buffer
	manifest, err := WriteBundle(&buf, BundleInput{Now: fixed, System: SystemInfo{OS: "linux", Arch: "amd64"}, Files: files})
	if err != nil {
		t.Fatalf("WriteBundle: %v", err)
	}
	if manifest.Redactions == 0 {
		t.Fatal("nothing was redacted")
	}
	entries := readBundle(t, buf.Bytes())
	if len(entries) != len(files)+2 { // + system.json + manifest.json
		t.Fatalf("archive has %d entries, want %d", len(entries), len(files)+2)
	}
	joined := strings.Join(func() []string {
		var all []string
		for _, v := range entries {
			all = append(all, v)
		}
		return all
	}(), "\n")
	for _, f := range fixtures {
		if strings.Contains(joined, f.needle) {
			t.Errorf("%s leaked into the bundle", f.leak)
		}
	}
	if !strings.Contains(entries["logs/plain.log"], "all good: 200 requests") {
		t.Error("the scrubber ate harmless content")
	}
	if !strings.Contains(entries["manifest.json"], BundleFormat) {
		t.Error("manifest is missing")
	}
}

func TestBundleRejectsTraversal(t *testing.T) {
	for _, bad := range []string{"../etc/passwd", "/etc/passwd", "a/../../b", "a\x00b", ""} {
		var buf bytes.Buffer
		_, err := WriteBundle(&buf, BundleInput{Now: fixed, Files: []BundleFile{{Name: bad, Content: []byte("x")}}})
		if err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestLuhn(t *testing.T) {
	for _, good := range []string{"4111111111111111", "5500005555555559"} {
		if !luhn(good) {
			t.Errorf("%s rejected", good)
		}
	}
	for _, bad := range []string{"4111111111111112", "1234", "abcdefghijklmnop"} {
		if luhn(bad) {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestBundleFilename(t *testing.T) {
	if got := BundleFilename(fixed); got != "sift-support-20261221T100000Z.tar.gz" {
		t.Fatalf("filename = %q", got)
	}
}
