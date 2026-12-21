package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestBuildDoctorReportAggregation(t *testing.T) {
	t.Parallel()

	passOnly := buildDoctorReport([]doctorCheck{
		{Name: "a", Status: doctorPass, Detail: "ok"},
		{Name: "b", Status: doctorWarn, Detail: "meh"},
	})
	if !passOnly.OK {
		t.Fatalf("expected report OK when no failures, got %+v", passOnly)
	}

	failed := buildDoctorReport([]doctorCheck{
		{Name: "a", Status: doctorPass, Detail: "ok"},
		{Name: "b", Status: doctorWarn, Detail: "meh"},
		{Name: "c", Status: doctorFail, Detail: "bad"},
	})
	if failed.OK {
		t.Fatalf("expected report not OK when a check fails, got %+v", failed)
	}

	warnOnly := buildDoctorReport([]doctorCheck{{Name: "a", Status: doctorWarn, Detail: "warn"}})
	if !warnOnly.OK {
		t.Fatalf("warn should keep report OK")
	}
}

func TestRenderDoctorJSONRoundTrip(t *testing.T) {
	t.Parallel()

	report := buildDoctorReport([]doctorCheck{
		{Name: "open_files", Status: doctorPass, Detail: "unlimited", LatencyMS: 1.5},
		{Name: "vault", Status: doctorSkip, Detail: "not configured", Enterprise: true},
	})
	b, err := renderDoctorJSON(report)
	if err != nil {
		t.Fatalf("renderDoctorJSON: %v", err)
	}
	s := string(b)
	for _, want := range []string{`"name"`, `"status"`, `"detail"`, `"latency_ms"`, `"enterprise"`, `"checks"`, `"ok"`} {
		if !strings.Contains(s, want) {
			t.Fatalf("json missing %s: %s", want, s)
		}
	}

	var got doctorReport
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.OK != report.OK || len(got.Checks) != len(report.Checks) {
		t.Fatalf("round trip mismatch: got %+v want %+v", got, report)
	}
	if got.Checks[0].Name != "open_files" || got.Checks[0].Status != doctorPass {
		t.Fatalf("unexpected first check: %+v", got.Checks[0])
	}
	if !got.Checks[1].Enterprise {
		t.Fatalf("expected enterprise flag preserved: %+v", got.Checks[1])
	}
}

func TestNTPPacketEncodeDecode(t *testing.T) {
	t.Parallel()

	tx := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)
	sec, frac := timeToNTP(tx)
	pkt := ntpPacket{Flags: 0x24, Stratum: 1, TransmitSeconds: sec, TransmitFraction: frac}
	raw := marshalNTPPacket(pkt)
	if len(raw) != ntpPacketSize {
		t.Fatalf("packet size=%d", len(raw))
	}
	decoded, err := unmarshalNTPPacket(raw)
	if err != nil {
		t.Fatalf("unmarshalNTPPacket: %v", err)
	}
	got := ntpTime(decoded.TransmitSeconds, decoded.TransmitFraction)
	// NTP fractional precision is ~232ps; allow 1ms.
	delta := got.Sub(tx)
	if delta < 0 {
		delta = -delta
	}
	if delta > time.Millisecond {
		t.Fatalf("timestamp delta too large: got %v want %v (delta %v)", got, tx, delta)
	}

	// Offset computation.
	local := tx.Add(250 * time.Millisecond)
	off := ntpOffset(tx, local)
	if off != -250*time.Millisecond {
		t.Fatalf("offset=%v want -250ms", off)
	}
}

func TestQueryNTPFakeUDPServer(t *testing.T) {
	// No t.Parallel: uses a real UDP socket.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("udp listen not available: %v", err)
	}
	defer pc.Close()

	serverTransmit := time.Now().Add(-2 * time.Second).UTC()
	go func() {
		buf := make([]byte, ntpPacketSize)
		n, addr, rerr := pc.ReadFrom(buf)
		if rerr != nil || n < ntpPacketSize {
			return
		}
		_ = buf
		resp := make([]byte, ntpPacketSize)
		resp[0] = 0x24
		sec, frac := timeToNTP(serverTransmit)
		binary.BigEndian.PutUint32(resp[40:44], sec)
		binary.BigEndian.PutUint32(resp[44:48], frac)
		_, _ = pc.WriteTo(resp, addr)
	}()

	offset, gotTransmit, err := queryNTP(pc.LocalAddr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("queryNTP: %v", err)
	}
	delta := gotTransmit.Sub(serverTransmit)
	if delta < 0 {
		delta = -delta
	}
	if delta > time.Millisecond {
		t.Fatalf("server transmit mismatch: got %v want %v", gotTransmit, serverTransmit)
	}
	// Offset should be roughly -2s (server behind local receive). Allow wide slack.
	if offset > -500*time.Millisecond || offset < -5*time.Second {
		t.Fatalf("unexpected offset: %v", offset)
	}
}

func TestCheckKeyPermissions(t *testing.T) {
	t.Parallel()

	if runtime.GOOS == "windows" {
		// Windows has no POSIX mode bits: the check must report a documented
		// skip instead of a false pass or fail, whatever the file mode.
		if got := checkKeyPermissions(t.TempDir()); got.Status != doctorSkip {
			t.Fatalf("windows status=%s, want skip (%s)", got.Status, got.Detail)
		}
		t.Skip("POSIX file modes are not enforced on Windows")
	}

	t.Run("secure key passes", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		key := filepath.Join(home, "issuer.key")
		if err := os.WriteFile(key, []byte("secret"), 0o600); err != nil {
			t.Fatalf("write key: %v", err)
		}
		got := checkKeyPermissions(home)
		if got.Status != doctorPass {
			t.Fatalf("status=%s detail=%s", got.Status, got.Detail)
		}
		if !strings.Contains(got.Detail, "1 private-key file") {
			t.Fatalf("detail=%s", got.Detail)
		}
	})

	t.Run("insecure key fails", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		key := filepath.Join(home, "issuer.pem")
		if err := os.WriteFile(key, []byte("secret"), 0o644); err != nil {
			t.Fatalf("write key: %v", err)
		}
		got := checkKeyPermissions(home)
		if got.Status != doctorFail {
			t.Fatalf("status=%s detail=%s", got.Status, got.Detail)
		}
		if !strings.Contains(got.Detail, "insecure") {
			t.Fatalf("detail=%s", got.Detail)
		}
	})

	t.Run("no keys passes", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		if err := os.WriteFile(filepath.Join(home, "readme.txt"), []byte("hi"), 0o644); err != nil {
			t.Fatalf("write: %v", err)
		}
		got := checkKeyPermissions(home)
		if got.Status != doctorPass {
			t.Fatalf("status=%s detail=%s", got.Status, got.Detail)
		}
		if !strings.Contains(got.Detail, "no private-key files") {
			t.Fatalf("detail=%s", got.Detail)
		}
	})
}

func TestCheckOpenFilesReturnsDetail(t *testing.T) {
	t.Parallel()
	got := checkOpenFiles()
	if strings.TrimSpace(got.Detail) == "" {
		t.Fatalf("expected non-empty detail: %+v", got)
	}
	if got.Name != "open_files" {
		t.Fatalf("name=%q", got.Name)
	}
	// Status is environment-dependent; just assert it's a known value.
	switch got.Status {
	case doctorPass, doctorWarn, doctorFail, doctorSkip:
	default:
		t.Fatalf("unknown status: %q", got.Status)
	}
	// On unix hosts we expect not-skip.
	if runtime.GOOS != "windows" && got.Status == doctorSkip {
		t.Fatalf("unexpected skip on %s: %+v", runtime.GOOS, got)
	}
}

func TestRenderDoctorHumanLines(t *testing.T) {
	t.Parallel()

	r := buildDoctorReport([]doctorCheck{
		{Name: "open_files", Status: doctorPass, Detail: "1048576 (limit ok)"},
		{Name: "memlock", Status: doctorWarn, Detail: "mlock failed"},
		{Name: "trust_store", Status: doctorFail, Detail: "bad permissions"},
		{Name: "vault", Status: doctorSkip, Detail: "not configured", Enterprise: true},
	})
	var buf bytes.Buffer
	renderDoctorHuman(&buf, r)
	out := buf.String()
	for _, want := range []string{"PASS  open_files", "WARN  memlock", "FAIL  trust_store", "SKIP  vault", "doctor: 1 passed, 1 warned, 1 failed, 1 skipped", "not ok"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output missing %q:\n%s", want, out)
		}
	}
}

func TestCheckClockSanitySkipWithoutNTP(t *testing.T) {
	t.Parallel()
	got := checkClock("", 500*time.Millisecond)
	if got.Name != "clock" {
		t.Fatalf("name=%q", got.Name)
	}
	// On a sane system clock this should be skip (no server) or pass; not fail.
	if got.Status == doctorFail {
		t.Fatalf("unexpected fail: %+v", got)
	}
	if got.Status != doctorSkip {
		t.Fatalf("expected skip without ntp server, got %+v", got)
	}
	if !strings.Contains(got.Detail, "--ntp-server") {
		t.Fatalf("detail=%q", got.Detail)
	}
}
