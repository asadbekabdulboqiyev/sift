package xray

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"runtime"
	"strings"
	"testing"
)

// encodeEvent builds one ring-buffer record exactly as bpf/xray.c writes it.
func encodeEvent(kind ProbeKind, pid uint32, latency, bytes uint64, port, family uint16, comm, path string) []byte {
	raw := make([]byte, EventSize)
	binary.LittleEndian.PutUint32(raw[0:4], uint32(kind))
	binary.LittleEndian.PutUint32(raw[4:8], pid)
	binary.LittleEndian.PutUint64(raw[8:16], latency)
	binary.LittleEndian.PutUint64(raw[16:24], bytes)
	binary.LittleEndian.PutUint16(raw[24:26], port)
	binary.LittleEndian.PutUint16(raw[26:28], family)
	copy(raw[32:48], comm)
	copy(raw[48:128], path)
	return raw
}

func TestDecodeEvent(t *testing.T) {
	raw := encodeEvent(ProbeTCPConnect, 4242, 1_500_000, 0, 5432, 2, "postgres", "")
	ev, err := DecodeEvent(raw)
	if err != nil {
		t.Fatalf("DecodeEvent: %v", err)
	}
	if ev.Kind != ProbeTCPConnect || ev.PID != 4242 || ev.LatencyNS != 1_500_000 || ev.Port != 5432 || ev.Family != 2 || ev.Comm != "postgres" {
		t.Fatalf("event = %+v", ev)
	}
	if ev.Kind.String() != "tcp_connect" {
		t.Fatalf("kind name = %q", ev.Kind.String())
	}

	// Fixed-width fields may fill the whole field without a NUL.
	full := encodeEvent(ProbeOpenat, 1, 0, 0, 0, 0, "0123456789abcdef", strings.Repeat("p", 80))
	ev, err = DecodeEvent(full)
	if err != nil || ev.Comm != "0123456789abcdef" || len(ev.Path) != 80 {
		t.Fatalf("full-width decode = %+v, %v", ev, err)
	}

	// Invalid UTF-8 is replaced, not passed through.
	bad := encodeEvent(ProbeExecve, 1, 0, 0, 0, 0, "sh", "/bin/\xffsh")
	ev, err = DecodeEvent(bad)
	if err != nil || !strings.Contains(ev.Path, "\uFFFD") {
		t.Fatalf("invalid UTF-8 decode = %+v, %v", ev, err)
	}

	if _, err := DecodeEvent(raw[:64]); err == nil {
		t.Fatal("a short record was accepted")
	}
	unknown := encodeEvent(ProbeKind(99), 1, 0, 0, 0, 0, "", "")
	if _, err := DecodeEvent(unknown); err == nil {
		t.Fatal("an unknown kind was accepted")
	}
}

func TestProbeKindNames(t *testing.T) {
	all := []ProbeKind{ProbeTCPConnect, ProbeTCPRetransmit, ProbeTCPDrop, ProbeRead, ProbeWrite, ProbeFutex, ProbeExecve, ProbeOpenat}
	seen := map[string]bool{}
	for _, k := range all {
		if !k.Valid() {
			t.Errorf("%d is not valid", k)
		}
		name := k.String()
		if seen[name] || strings.HasPrefix(name, "kind(") {
			t.Errorf("bad or duplicate name %q", name)
		}
		seen[name] = true
	}
	if ProbeKind(0).Valid() || ProbeKind(9).Valid() {
		t.Error("out-of-range kinds are valid")
	}
	if ProbeKind(42).String() != "kind(42)" {
		t.Errorf("unknown name = %q", ProbeKind(42).String())
	}
}

func TestProbeKindJSON(t *testing.T) {
	raw, err := json.Marshal(ProbeTCPConnect)
	if err != nil || string(raw) != `"tcp_connect"` {
		t.Fatalf("marshal = %s, %v", raw, err)
	}
	var k ProbeKind
	if err := json.Unmarshal(raw, &k); err != nil || k != ProbeTCPConnect {
		t.Fatalf("unmarshal name = %d, %v", k, err)
	}
	if err := json.Unmarshal([]byte(`2`), &k); err != nil || k != ProbeTCPRetransmit {
		t.Fatalf("unmarshal number = %d, %v", k, err)
	}
	for _, bad := range []string{`"nope"`, `true`, `{}`} {
		if err := json.Unmarshal([]byte(bad), &k); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestPortService(t *testing.T) {
	cases := map[uint16]string{5432: "PostgreSQL", 6379: "Redis", 443: "HTTPS upstream", 1: ""}
	for port, want := range cases {
		if got := PortService(port); got != want {
			t.Errorf("PortService(%d) = %q, want %q", port, got, want)
		}
	}
}

func TestIASTAlertFor(t *testing.T) {
	cases := []struct {
		ev       ProbeEvent
		want     bool
		severity string
	}{
		{ProbeEvent{Kind: ProbeExecve, PID: 7, Comm: "nginx", Path: "/bin/sh"}, true, "high"},
		{ProbeEvent{Kind: ProbeExecve, PID: 7, Comm: "java", Path: "/usr/bin/curl"}, true, "high"},
		{ProbeEvent{Kind: ProbeExecve, PID: 7, Comm: "api", Path: "/usr/bin/python3"}, true, "medium"},
		{ProbeEvent{Kind: ProbeExecve, PID: 7, Comm: "api", Path: "/usr/bin/go"}, false, ""},
		{ProbeEvent{Kind: ProbeExecve, PID: 7}, false, ""},
		{ProbeEvent{Kind: ProbeOpenat, PID: 9, Comm: "www", Path: "/etc/shadow"}, true, "high"},
		{ProbeEvent{Kind: ProbeOpenat, PID: 9, Comm: "www", Path: "/srv/app/.env"}, true, "medium"},
		{ProbeEvent{Kind: ProbeOpenat, PID: 9, Comm: "www", Path: "/home/u/.ssh/id_rsa"}, true, "high"},
		{ProbeEvent{Kind: ProbeOpenat, PID: 9, Comm: "www", Path: "/usr/share/zoneinfo/UTC"}, false, ""},
		{ProbeEvent{Kind: ProbeTCPConnect, PID: 9, Port: 5432}, false, ""},
	}
	for _, tc := range cases {
		alert, ok := IASTAlertFor(tc.ev)
		if ok != tc.want {
			t.Errorf("%+v: ok = %v, want %v", tc.ev, ok, tc.want)
			continue
		}
		if ok && (alert.Severity != tc.severity || alert.PID != tc.ev.PID || alert.Why == "") {
			t.Errorf("%+v: alert = %+v", tc.ev, alert)
		}
	}
}

func TestIASTAlertsDeduplicatesAndRanks(t *testing.T) {
	events := []ProbeEvent{
		{Kind: ProbeOpenat, PID: 2, Path: "/srv/.env"},
		{Kind: ProbeExecve, PID: 1, Path: "/bin/sh"},
		{Kind: ProbeOpenat, PID: 2, Path: "/srv/.env"}, // duplicate
		{Kind: ProbeOpenat, PID: 3, Path: "/etc/shadow"},
		{Kind: ProbeTCPConnect, PID: 4},
	}
	alerts := IASTAlerts(events)
	if len(alerts) != 3 {
		t.Fatalf("alerts = %d (%+v), want 3", len(alerts), alerts)
	}
	if alerts[0].Severity != "high" || alerts[len(alerts)-1].Severity != "medium" {
		t.Fatalf("alerts are not severity-ranked: %+v", alerts)
	}
	// Deterministic.
	again := IASTAlerts(events)
	for i := range alerts {
		if alerts[i] != again[i] {
			t.Fatalf("two runs differ: %+v vs %+v", alerts, again)
		}
	}
}

func TestAttribute(t *testing.T) {
	events := []ProbeEvent{
		{Kind: ProbeTCPConnect, PID: 10, Comm: "api", Port: 5432, LatencyNS: 2_000_000},
		{Kind: ProbeTCPConnect, PID: 10, Comm: "api", Port: 5432, LatencyNS: 4_000_000},
		{Kind: ProbeTCPRetransmit, PID: 10, Comm: "api", Port: 5432},
		{Kind: ProbeRead, PID: 11, Comm: "worker", LatencyNS: 9_000_000},
	}
	got := Attribute(events)
	if len(got) != 3 {
		t.Fatalf("attribution = %+v", got)
	}
	top := got[0]
	if top.PID != 10 || top.Port != 5432 || top.Kind != ProbeTCPConnect || top.Events != 2 || top.TotalLatencyNS != 6_000_000 || top.MaxLatencyNS != 4_000_000 {
		t.Fatalf("top = %+v", top)
	}
	if top.Service != "PostgreSQL" {
		t.Fatalf("service = %q", top.Service)
	}
	// Equal event counts break on aggregated latency: the 9 ms read before
	// the zero-latency retransmit.
	if got[1].Kind != ProbeRead || got[2].Kind != ProbeTCPRetransmit {
		t.Fatalf("ranking = %+v", got)
	}
	if again := Attribute(events); len(again) != len(got) || again[0] != got[0] {
		t.Fatal("attribution is not deterministic")
	}
}

func TestAnalyzeDeepWithProbeEvents(t *testing.T) {
	latency := []float64{10, 12, 15, 20, 28, 40, 55, 70, 90, 110}
	deltas := make([]ProcDelta, len(latency))
	for i := range deltas {
		deltas[i] = ProcDelta{ListenDrops: uint64(i * i)}
	}
	events := []ProbeEvent{
		{Kind: ProbeTCPConnect, PID: 42, Comm: "api", Port: 5432, LatencyNS: 3_000_000},
		{Kind: ProbeExecve, PID: 42, Comm: "www", Path: "/bin/sh"},
	}
	v := AnalyzeDeep(DeepInput{
		Latency: latency, Deltas: deltas, Platform: "linux",
		ProbeEvents: events, Sensor: ProbeStatus{Sensor: "ebpf", Active: true},
	}, 110, 450)
	if v.Sensor != "EBPF: ACTIVE" {
		t.Fatalf("sensor = %q", v.Sensor)
	}
	if len(v.Attribution) != 2 || len(v.IAST) != 1 || v.IAST[0].Path != "/bin/sh" {
		t.Fatalf("attribution=%+v iast=%+v", v.Attribution, v.IAST)
	}
	for _, want := range []string{"Kernel evidence: tcp_connect on PID 42", "port 5432 (PostgreSQL)", "IAST: 1 runtime exploit"} {
		if !strings.Contains(v.Verdict, want) {
			t.Errorf("verdict %q is missing %q", v.Verdict, want)
		}
	}

	// A fallback sensor is labelled as such and contributes no attribution.
	fb := AnalyzeDeep(DeepInput{Latency: latency, Deltas: deltas, Platform: runtime.GOOS}, 110, 450)
	if fb.Sensor != "EBPF: FALLBACK" || len(fb.Attribution) != 0 {
		t.Fatalf("fallback = %+v", fb)
	}
}

func TestProbeFallbackCollector(t *testing.T) {
	c := NewProbeCollector(ProbeOptions{OptIn: true})
	if c.Name() != "fallback" {
		t.Fatalf("name = %q", c.Name())
	}
	st := c.Status()
	if st.Active || st.Label() != "EBPF: FALLBACK" || st.Reason == "" {
		t.Fatalf("status = %+v", st)
	}
	// Not opted in: still a usable fallback collector.
	if got := NewProbeCollector(ProbeOptions{}).Status(); got.Active {
		t.Fatalf("not-opted-in status = %+v", got)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRegisterProbeFactory(t *testing.T) {
	// A fake factory proves the selection order without any kernel.
	RegisterProbeFactory("fake", func(ProbeOptions) (ProbeCollector, bool) { return fakeProbe{}, true })
	defer func() { probeFactories = probeFactories[:len(probeFactories)-1] }()
	c := NewProbeCollector(ProbeOptions{OptIn: true})
	if _, ok := c.(fakeProbe); !ok {
		t.Fatalf("collector = %T, want the registered fake", c)
	}
	if c.Status().Label() != "EBPF: ACTIVE" {
		t.Fatalf("status = %+v", c.Status())
	}
}

type fakeProbe struct{}

func (fakeProbe) Name() string                                      { return "fake" }
func (fakeProbe) Status() ProbeStatus                               { return ProbeStatus{Sensor: "ebpf", Active: true} }
func (fakeProbe) Run(ctx context.Context, _ func(ProbeEvent)) error { <-ctx.Done(); return nil }
func (fakeProbe) Close() error                                      { return nil }
