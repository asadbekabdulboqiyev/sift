package xray

// probe.go - the kernel sensor contract and the ring-buffer event model.
//
// The eBPF sensor (internal/xray/ebpf, Linux + `ebpf` build tag) emits fixed
// 128-byte records through a ring buffer. Decoding them is pure Go, so it is
// tested on every platform with crafted records even where no probe can run.
//
// The collector is pluggable: a build without eBPF support registers no
// factory, NewProbeCollector returns the fallback collector, and its status
// says EBPF: FALLBACK with the reason. Nothing in the load test depends on a
// probe being present.

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
)

// ProbeKind is the record type.
type ProbeKind uint32

// The wire kinds. They are part of the ring-buffer ABI with bpf/xray.c.
const (
	ProbeTCPConnect    ProbeKind = 1 // port = destination, latency = connect time
	ProbeTCPRetransmit ProbeKind = 2 // port = destination
	ProbeTCPDrop       ProbeKind = 3 // port = destination, bytes = queue drops
	ProbeRead          ProbeKind = 4 // latency = read() duration
	ProbeWrite         ProbeKind = 5 // latency = write() duration
	ProbeFutex         ProbeKind = 6 // latency = futex wait
	ProbeExecve        ProbeKind = 7 // path = executed file
	ProbeOpenat        ProbeKind = 8 // path = opened file
)

// EventSize is the fixed record size (see bpf/xray.c).
const EventSize = 128

// String names the kind.
func (k ProbeKind) String() string {
	switch k {
	case ProbeTCPConnect:
		return "tcp_connect"
	case ProbeTCPRetransmit:
		return "tcp_retransmit"
	case ProbeTCPDrop:
		return "tcp_drop"
	case ProbeRead:
		return "read"
	case ProbeWrite:
		return "write"
	case ProbeFutex:
		return "futex"
	case ProbeExecve:
		return "execve"
	case ProbeOpenat:
		return "openat"
	}
	return fmt.Sprintf("kind(%d)", uint32(k))
}

// Valid reports whether the kind is part of the ABI.
func (k ProbeKind) Valid() bool { return k >= ProbeTCPConnect && k <= ProbeOpenat }

// allProbeKinds is the ABI in order, for name round trips.
var allProbeKinds = []ProbeKind{
	ProbeTCPConnect, ProbeTCPRetransmit, ProbeTCPDrop, ProbeRead,
	ProbeWrite, ProbeFutex, ProbeExecve, ProbeOpenat,
}

// MarshalJSON writes the kind as its name so a report reads "tcp_connect".
func (k ProbeKind) MarshalJSON() ([]byte, error) { return json.Marshal(k.String()) }

// UnmarshalJSON accepts the name (the canonical form) or the raw number.
func (k *ProbeKind) UnmarshalJSON(data []byte) error {
	var name string
	if err := json.Unmarshal(data, &name); err == nil {
		for _, candidate := range allProbeKinds {
			if candidate.String() == name {
				*k = candidate
				return nil
			}
		}
		return fmt.Errorf("xray: unknown probe kind %q", name)
	}
	var n uint32
	if err := json.Unmarshal(data, &n); err != nil {
		return fmt.Errorf("xray: probe kind: %w", err)
	}
	*k = ProbeKind(n)
	return nil
}

// ProbeEvent is one decoded kernel event.
type ProbeEvent struct {
	Kind      ProbeKind `json:"kind"`
	PID       uint32    `json:"pid"`
	Comm      string    `json:"comm,omitempty"`
	Port      uint16    `json:"port,omitempty"`
	Family    uint16    `json:"family,omitempty"`
	LatencyNS uint64    `json:"latency_ns,omitempty"`
	Bytes     uint64    `json:"bytes,omitempty"`
	Path      string    `json:"path,omitempty"`
}

// PortService names the downstream service a port usually is, so a verdict
// can say "PostgreSQL" instead of ":5432".
func PortService(port uint16) string {
	switch port {
	case 5432:
		return "PostgreSQL"
	case 3306:
		return "MySQL"
	case 6379:
		return "Redis"
	case 27017:
		return "MongoDB"
	case 9200:
		return "Elasticsearch"
	case 443:
		return "HTTPS upstream"
	case 80:
		return "HTTP upstream"
	case 8443:
		return "HTTPS upstream"
	case 8080:
		return "HTTP upstream"
	case 9092:
		return "Kafka"
	}
	return ""
}

// DecodeEvent decodes one 128-byte ring-buffer record:
//
//	 0 u32 kind      4 u32 pid       8 u64 latency_ns
//	16 u64 bytes    24 u16 port     26 u16 family
//	28 u32 reserved 32 char comm[16] 48 char path[80]
//
// Both strings are NUL-terminated and may fill their field entirely.
func DecodeEvent(raw []byte) (ProbeEvent, error) {
	if len(raw) < EventSize {
		return ProbeEvent{}, fmt.Errorf("xray: event record is %d bytes, want %d", len(raw), EventSize)
	}
	ev := ProbeEvent{
		Kind:      ProbeKind(binary.LittleEndian.Uint32(raw[0:4])),
		PID:       binary.LittleEndian.Uint32(raw[4:8]),
		LatencyNS: binary.LittleEndian.Uint64(raw[8:16]),
		Bytes:     binary.LittleEndian.Uint64(raw[16:24]),
		Port:      binary.LittleEndian.Uint16(raw[24:26]),
		Family:    binary.LittleEndian.Uint16(raw[26:28]),
		Comm:      cString(raw[32:48]),
		Path:      cString(raw[48:128]),
	}
	if !ev.Kind.Valid() {
		return ProbeEvent{}, fmt.Errorf("xray: unknown event kind %d", uint32(ev.Kind))
	}
	return ev, nil
}

// cString trims at the first NUL and keeps the result valid UTF-8.
func cString(b []byte) string {
	if i := strings.IndexByte(string(b), 0); i >= 0 {
		b = b[:i]
	}
	return strings.TrimSpace(strings.ToValidUTF8(string(b), "\uFFFD"))
}

// ProbeStatus is the sensor state surfaced as EBPF: ACTIVE | FALLBACK.
type ProbeStatus struct {
	Sensor string `json:"sensor"` // ebpf or fallback
	Active bool   `json:"active"`
	Reason string `json:"reason,omitempty"`
}

// Label is the one-line form the CLI and the dashboard show.
func (s ProbeStatus) Label() string {
	if s.Active {
		return "EBPF: ACTIVE"
	}
	return "EBPF: FALLBACK"
}

// ProbeOptions configures the sensor.
type ProbeOptions struct {
	// OptIn is the operator switch; false collects nothing.
	OptIn bool
	// ObjectPath is the prebuilt BPF object (built on a Linux host by
	// `make ebpf`; never compiled at runtime).
	ObjectPath string
	// TargetPIDs restricts collection to these PIDs (empty = all).
	TargetPIDs []uint32
}

// ProbeCollector is the sensor contract.
type ProbeCollector interface {
	Name() string
	Status() ProbeStatus
	Run(ctx context.Context, sink func(ProbeEvent)) error
	Close() error
}

// ProbeFactory builds a collector; ok=false means "cannot run here".
type ProbeFactory func(ProbeOptions) (ProbeCollector, bool)

var probeFactories []struct {
	name    string
	factory ProbeFactory
}

// RegisterProbeFactory lets a tagged build (internal/xray/ebpf) add its
// collector. The last registration wins, and the fallback is always kept.
func RegisterProbeFactory(name string, f ProbeFactory) {
	for i := range probeFactories {
		if probeFactories[i].name == name {
			probeFactories[i].factory = f
			return
		}
	}
	probeFactories = append(probeFactories, struct {
		name    string
		factory ProbeFactory
	}{name, f})
}

// NewProbeCollector returns the best available collector: a registered eBPF
// one when opted in and loadable, the explicit fallback otherwise.
func NewProbeCollector(opts ProbeOptions) ProbeCollector {
	if opts.OptIn {
		for _, entry := range probeFactories {
			if c, ok := entry.factory(opts); ok && c != nil {
				return c
			}
		}
	}
	return fallbackCollector{opts: opts}
}

// fallbackCollector is the honest default: no kernel probes, a stated reason.
type fallbackCollector struct{ opts ProbeOptions }

func (fallbackCollector) Name() string { return "fallback" }

func (fallbackCollector) Status() ProbeStatus {
	reason := "eBPF probes are not compiled into this build (build with -tags ebpf on Linux)"
	if runtime.GOOS != "linux" {
		reason = "eBPF probes require Linux; this build runs on " + runtime.GOOS + " (the /proc counters still work where they exist)"
	}
	return ProbeStatus{Sensor: "fallback", Active: false, Reason: reason}
}

// Run blocks until the context ends: there are no probe events to emit, and
// the /proc sampler stays in charge of host counters.
func (fallbackCollector) Run(ctx context.Context, _ func(ProbeEvent)) error {
	<-ctx.Done()
	return nil
}

func (fallbackCollector) Close() error { return nil }
