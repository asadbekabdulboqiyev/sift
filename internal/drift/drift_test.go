package drift

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSurfaceNormalizeAndDigest(t *testing.T) {
	a := Surface{
		Endpoints:  []string{" /b ", "/a", "/a", ""},
		Ports:      []int{443, 22, 443, 0, 70000},
		TLSCiphers: []string{"tls_aes_128_gcm_sha256", "TLS_AES_128_GCM_SHA256"},
	}
	n := a.Normalize()
	if strings.Join(n.Endpoints, ",") != "/a,/b" {
		t.Fatalf("endpoints = %v", n.Endpoints)
	}
	if len(n.Ports) != 2 || n.Ports[0] != 22 || n.Ports[1] != 443 {
		t.Fatalf("ports = %v", n.Ports)
	}
	if len(n.TLSCiphers) != 1 {
		t.Fatalf("ciphers = %v", n.TLSCiphers)
	}
	b := Surface{Endpoints: []string{"/b", "/a"}, Ports: []int{22, 443}, TLSCiphers: n.TLSCiphers}
	if a.Digest() != b.Digest() {
		t.Fatal("normalization must make the digest order-independent")
	}
	if a.Digest() == (Surface{Endpoints: []string{"/a"}}).Digest() {
		t.Fatal("different surfaces share a digest")
	}
}

func TestCompareKinds(t *testing.T) {
	base := Surface{
		Endpoints:  []string{"/api/v1"},
		Ports:      []int{443},
		TLSCiphers: []string{"TLS_AES_128_GCM_SHA256"},
		Findings:   []string{"missing-hsts"},
		CVEs:       []string{"CVE-2025-0001"},
	}
	if alerts := Compare(base, base); len(alerts) != 0 {
		t.Fatalf("identical surfaces produced %v", alerts)
	}
	cur := Surface{
		Endpoints:  []string{"/api/v1", "/api/v2/admin"},
		Ports:      []int{443, 8443},
		TLSCiphers: []string{"TLS_AES_128_GCM_SHA256", "TLS_RSA_WITH_3DES_EDE_CBC_SHA"},
		Findings:   []string{"missing-hsts", "verbose-error"},
		CVEs:       []string{"CVE-2025-0001", "CVE-2026-9999"},
	}
	alerts := Compare(base, cur)
	kinds := map[string]int{}
	for _, a := range alerts {
		kinds[a.Kind]++
		if a.Detail == "" || a.Severity == "" {
			t.Fatalf("incomplete alert %+v", a)
		}
	}
	want := map[string]int{KindNewEndpoint: 1, KindNewPort: 1, KindTLSDowngrade: 1, KindNewFinding: 1, KindNewCVE: 1}
	for k, n := range want {
		if kinds[k] != n {
			t.Errorf("%s: %d alerts, want %d (%v)", k, kinds[k], n, alerts)
		}
	}
	// Removed exposure is not drift in the dangerous direction.
	if alerts := Compare(cur, base); len(alerts) != 0 {
		t.Fatalf("downgrading to the smaller surface produced %v", alerts)
	}
	// Deterministic order.
	again := Compare(base, cur)
	for i := range alerts {
		if alerts[i] != again[i] {
			t.Fatal("alert order is not deterministic")
		}
	}
}

func TestCompareTLSRanking(t *testing.T) {
	strong := Surface{TLSCiphers: []string{"TLS_AES_256_GCM_SHA384"}}
	weak := Surface{TLSCiphers: []string{"TLS_AES_256_GCM_SHA384", "TLS_RSA_WITH_RC4_128_SHA"}}
	if got := Compare(strong, weak); len(got) != 1 || got[0].Kind != KindTLSDowngrade {
		t.Fatalf("1.3 -> RC4 = %v", got)
	}
	if got := Compare(weak, strong); len(got) != 0 {
		t.Fatalf("RC4 -> 1.3 flagged: %v", got)
	}
}

func TestMultiEmitter(t *testing.T) {
	ctx := context.Background()
	boom := errors.New("siem down")
	var gotA, gotB int
	fail := EmitterFunc(func(context.Context, []Alert) error { gotA++; return boom })
	ok := EmitterFunc(func(_ context.Context, alerts []Alert) error { gotB += len(alerts); return nil })
	err := MultiEmitter{fail, nil, ok}.Emit(ctx, []Alert{{Kind: KindNewPort}, {Kind: KindNewCVE}})
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the failing emitter's error", err)
	}
	if gotA != 1 || gotB != 2 {
		t.Fatalf("fan-out stopped early: fail=%d ok=%d", gotA, gotB)
	}
}

func TestSchedule(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	hourly := Schedule{Interval: time.Hour, NextRun: start}
	if hourly.Due(start.Add(-time.Minute)) {
		t.Fatal("due before its next run")
	}
	if !hourly.Due(start) || !hourly.Due(start.Add(90*time.Minute)) {
		t.Fatal("not due at or after the slot")
	}
	// Two missed intervals collapse into the next future slot.
	if got := hourly.Next(start.Add(90 * time.Minute)); !got.Equal(start.Add(2 * time.Hour)) {
		t.Fatalf("Next = %s", got)
	}
	if got := (Schedule{Interval: time.Hour}).Next(start); !got.Equal(start.Add(time.Hour)) {
		t.Fatalf("zero NextRun Next = %s", got)
	}
	if got := (Schedule{}).Next(start); !got.IsZero() {
		t.Fatalf("no interval Next = %s", got)
	}
}

func TestStateRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "drift-state.json")
	if st, err := LoadState(path); err != nil || !st.LastRun.IsZero() {
		t.Fatalf("missing file = %+v, %v", st, err)
	}
	want := State{Schedule: Schedule{Interval: time.Hour, NextRun: time.Now().UTC()}, LastDigest: "abc"}
	if err := SaveState(path, want); err != nil {
		t.Fatal(err)
	}
	got, err := LoadState(path)
	if err != nil || got.LastDigest != want.LastDigest || !got.Schedule.NextRun.Equal(want.Schedule.NextRun) {
		t.Fatalf("round-trip = %+v, %v", got, err)
	}
}

func TestEngineTick(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	statePath := filepath.Join(t.TempDir(), "state.json")
	if err := SaveState(statePath, State{Schedule: Schedule{Interval: time.Hour}}); err != nil {
		t.Fatal(err)
	}

	surface := Surface{Endpoints: []string{"/a"}, Ports: []int{443}}
	scans := 0
	var emitted []Alert
	eng := &Engine{
		Baseline:  Baseline{Surface: Surface{}},
		StatePath: statePath,
		Now:       func() time.Time { return now },
		Scan: func(context.Context) (Surface, error) {
			scans++
			return surface, nil
		},
		Emit: EmitterFunc(func(_ context.Context, alerts []Alert) error {
			emitted = append(emitted, alerts...)
			return nil
		}),
	}
	// First tick: schedule zero => due immediately.
	ran, alerts, err := eng.Tick(ctx)
	if err != nil || !ran || len(alerts) != 2 || scans != 1 {
		t.Fatalf("first tick: ran=%v alerts=%v err=%v scans=%d", ran, alerts, err, scans)
	}
	// Second tick at the same instant: not due.
	ran, _, err = eng.Tick(ctx)
	if err != nil || ran || scans != 1 {
		t.Fatalf("second tick: ran=%v err=%v scans=%d", ran, err, scans)
	}
	// Advance past the hour: due again.
	now = now.Add(time.Hour + time.Minute)
	if ran, _, err = eng.Tick(ctx); err != nil || !ran || scans != 2 {
		t.Fatalf("third tick: ran=%v err=%v scans=%d", ran, err, scans)
	}
	if len(emitted) != 4 {
		t.Fatalf("emitted = %v", emitted)
	}

	// A scan failure does not advance the schedule (it retries next tick).
	failing := &Engine{
		StatePath: statePath,
		Now:       func() time.Time { return now.Add(2 * time.Hour) },
		Scan:      func(context.Context) (Surface, error) { return Surface{}, errors.New("scanner down") },
	}
	if ran, _, err := failing.Tick(ctx); !ran || err == nil {
		t.Fatalf("failing tick: ran=%v err=%v", ran, err)
	}

	// An emit failure is returned but the schedule is still persisted.
	emitBoom := errors.New("siem down")
	emitFail := &Engine{
		Baseline:  Baseline{Surface: Surface{}},
		StatePath: statePath,
		Now:       func() time.Time { return now.Add(3 * time.Hour) },
		Scan:      func(context.Context) (Surface, error) { return surface, nil },
		Emit:      EmitterFunc(func(context.Context, []Alert) error { return emitBoom }),
	}
	ran, alerts, err = emitFail.Tick(ctx)
	if !ran || len(alerts) == 0 || !errors.Is(err, emitBoom) {
		t.Fatalf("emit failure: ran=%v alerts=%v err=%v", ran, alerts, err)
	}
	st, _ := LoadState(statePath)
	if st.LastRun.IsZero() || !st.Schedule.NextRun.After(now.Add(3*time.Hour)) {
		t.Fatalf("state not persisted after an emit failure: %+v", st)
	}

	// No scan function is a configuration error, not a silent no-op.
	if _, _, err := (&Engine{}).Tick(ctx); err == nil {
		t.Fatal("engine without a scan function did not fail")
	}
}

func TestBaselineRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	b := Baseline{Surface: Surface{Endpoints: []string{"/x"}, Ports: []int{443}}, Signature: "sig", SignedAt: time.Now().UTC().Truncate(time.Second)}
	if err := b.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := LoadBaseline(path)
	if err != nil || got.Signature != "sig" || len(got.Surface.Endpoints) != 1 {
		t.Fatalf("round-trip = %+v, %v", got, err)
	}
}
