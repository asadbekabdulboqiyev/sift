package xray

import (
	"errors"
	"runtime"
	"strings"
	"testing"
)

const snmpFixture = `Ip: Forwarding DefaultTTL InReceives
Ip: 2 64 100
Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts
Tcp: 1 200 120000 -1 10 10 1 0 3 100 90 7 0 0
`

const netstatFixture = `TcpExt: SyncookiesSent ListenOverflows ListenDrops TCPTimeouts
TcpExt: 0 12 15 3
`

const statFixture = `cpu  100 0 50 1000 20 5 0 0 0 0
cpu0 50 0 25 500 10 2 0 0 0 0
intr 1234
ctxt 98765
btime 1700000000
processes 42
`

func TestParseSNMPRetrans(t *testing.T) {
	got, err := parseSNMPRetrans(strings.NewReader(snmpFixture))
	if err != nil {
		t.Fatalf("parseSNMPRetrans: %v", err)
	}
	if got != 7 {
		t.Fatalf("RetransSegs = %d, want 7", got)
	}
	if _, err := parseSNMPRetrans(strings.NewReader("Tcp: A B\nTcp: 1 2\n")); err == nil {
		t.Fatal("a missing column was accepted")
	}
	if _, err := parseSNMPRetrans(strings.NewReader("")); err == nil {
		t.Fatal("an empty file was accepted")
	}
}

func TestParseNetstatListen(t *testing.T) {
	o, d, err := parseNetstatListen(strings.NewReader(netstatFixture))
	if err != nil {
		t.Fatalf("parseNetstatListen: %v", err)
	}
	if o != 12 || d != 15 {
		t.Fatalf("overflows=%d drops=%d, want 12/15", o, d)
	}
	if _, _, err := parseNetstatListen(strings.NewReader("TcpExt: ListenOverflows\nTcpExt: x\n")); err == nil {
		t.Fatal("a non-numeric value was accepted")
	}
}

func TestParseStatCounters(t *testing.T) {
	iowait, ctxt, err := parseStatCounters(strings.NewReader(statFixture))
	if err != nil {
		t.Fatalf("parseStatCounters: %v", err)
	}
	if iowait != 20 || ctxt != 98765 {
		t.Fatalf("iowait=%d ctxt=%d, want 20/98765", iowait, ctxt)
	}
	if _, _, err := parseStatCounters(strings.NewReader("ctxt 1\n")); err == nil {
		t.Fatal("a file without the aggregate cpu line was accepted")
	}
}

func TestParseFileNRAndScalar(t *testing.T) {
	alloc, max, err := parseFileNR(strings.NewReader("1536\t0\t9223372036854775807\n"))
	if err != nil || alloc != 1536 || max != 9223372036854775807 {
		t.Fatalf("file-nr = %d/%d, %v", alloc, max, err)
	}
	if _, _, err := parseFileNR(strings.NewReader("1 2")); err == nil {
		t.Fatal("a short file-nr was accepted")
	}
	if n, err := parseScalarInt(strings.NewReader("4096\n")); err != nil || n != 4096 {
		t.Fatalf("somaxconn = %d, %v", n, err)
	}
	if _, err := parseScalarInt(strings.NewReader("")); err == nil {
		t.Fatal("an empty scalar was accepted")
	}
}

func TestProcSampleDelta(t *testing.T) {
	prev := ProcSample{TCPRetransSegs: 10, ListenDrops: 5, IOWaitJiffies: 100, ContextSwitches: 1000, FDsAllocated: 100, FDsMax: 400}
	cur := ProcSample{TCPRetransSegs: 14, ListenDrops: 9, IOWaitJiffies: 130, ContextSwitches: 1250, FDsAllocated: 200, FDsMax: 400}
	d := cur.Delta(prev)
	if d.TCPRetransSegs != 4 || d.ListenDrops != 4 || d.IOWaitJiffies != 30 || d.ContextSwitches != 250 {
		t.Fatalf("delta = %+v", d)
	}
	if d.FDUsedPct != 50 {
		t.Fatalf("fd used = %v%%, want 50", d.FDUsedPct)
	}
	// A counter reset (reboot or namespace change) saturates at zero, never
	// wraps to a huge positive number.
	reset := ProcSample{TCPRetransSegs: 1}.Delta(prev)
	if reset.TCPRetransSegs != 0 || reset.ContextSwitches != 0 {
		t.Fatalf("reset delta = %+v", reset)
	}
	if !(ProcDelta{}).IsZero() || d.IsZero() {
		t.Fatal("IsZero is wrong")
	}
}

func TestProcCollectorOnThisPlatform(t *testing.T) {
	c := NewProcCollector()
	_, _, err := c.Sample()
	if runtime.GOOS == "linux" {
		if err != nil {
			t.Skipf("this Linux host has no readable /proc counters: %v", err)
		}
		return
	}
	if !errors.Is(err, ErrProcUnsupported) {
		t.Fatalf("err = %v, want ErrProcUnsupported on %s", err, runtime.GOOS)
	}
	if PlatformName() != runtime.GOOS {
		t.Fatalf("PlatformName = %q", PlatformName())
	}
}
