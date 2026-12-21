//go:build linux && ebpf

package ebpf

// kernel_harness_linux_test.go - the real-kernel verification harness.
//
// scripts/verify-ebpf-linux.sh runs it as root on Linux: both objects are
// loaded into the kernel (any verifier rejection fails the test), IAST events
// are triggered by a synthetic child process, and the XDP program is exercised
// with BPF_PROG_TEST_RUN on crafted packets (a blocked source must be dropped,
// a fresh one passed). It prints one HARNESS-RESULT JSON line the script turns
// into the proof.

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os/exec"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"

	"github.com/asadbekabdulboqiyev/sift/internal/xray"
)

func TestKernelHarness(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// ---- xray.o: load, attach the IAST probes, trigger them -----------------
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(embeddedObject))
	if err != nil {
		t.Fatalf("parse xray.o: %v", err)
	}
	var objs objects
	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		t.Fatalf("verifier rejected xray.o: %v", err)
	}
	defer func() { _ = objs.close() }()
	execTP, err := link.Tracepoint("syscalls", "sys_enter_execve", objs.Execve, nil)
	if err != nil {
		t.Fatalf("attach execve: %v", err)
	}
	defer func() { _ = execTP.Close() }()
	openTP, err := link.Tracepoint("syscalls", "sys_enter_openat", objs.Openat, nil)
	if err != nil {
		t.Fatalf("attach openat: %v", err)
	}
	defer func() { _ = openTP.Close() }()
	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		t.Fatalf("ring buffer: %v", err)
	}
	defer func() { _ = rd.Close() }()

	go func() {
		// Spawn a shell and read a file: one execve + several openat events.
		_ = exec.CommandContext(ctx, "/bin/sh", "-c", "cat /etc/hosts >/dev/null").Run()
	}()

	want := map[xray.ProbeKind]bool{xray.ProbeExecve: true, xray.ProbeOpenat: true}
	seen := map[xray.ProbeKind]int{}
	deadline := time.After(15 * time.Second)
	for len(seen) < len(want) {
		select {
		case <-deadline:
			t.Fatalf("no synthetic IAST events captured: %v", seen)
		default:
		}
		rec, err := rd.Read()
		if err != nil {
			t.Fatalf("ring buffer read: %v", err)
		}
		ev, err := xray.DecodeEvent(rec.RawSample)
		if err != nil {
			continue
		}
		if want[ev.Kind] {
			seen[ev.Kind]++
		}
	}
	if len(xray.IASTAlerts([]xray.ProbeEvent{{Kind: xray.ProbeExecve, PID: 1, Path: "/bin/sh"}})) == 0 {
		t.Fatal("the IAST rules did not classify a synthetic shell spawn")
	}

	// ---- xdp_shield.o: load, then drop a blocked source and pass a fresh one
	xspec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(embeddedXDPObject))
	if err != nil {
		t.Fatalf("parse xdp_shield.o: %v", err)
	}
	var xobjs xdpObjects
	if err := xspec.LoadAndAssign(&xobjs, nil); err != nil {
		t.Fatalf("verifier rejected xdp_shield.o: %v", err)
	}
	defer func() { _ = xobjs.close() }()
	if err := xobjs.Config.Update(uint32(0), xdpConfig{RateMilliPerSec: 1_000_000, BurstMilli: 1_000_000, TTLNS: uint64(time.Minute), Enabled: 1}, ebpf.UpdateAny); err != nil {
		t.Fatalf("config: %v", err)
	}
	blockedKey := binary.BigEndian.Uint32([]byte{203, 0, 113, 9})
	if err := xobjs.BlockedIPs.Update(blockedKey, xdpBlockEntry{ExpiresNS: monotonicNS() + uint64(time.Hour), Reason: 1}, ebpf.UpdateAny); err != nil {
		t.Fatalf("block %d: %v", blockedKey, err)
	}

	dropRet, _, err := xobjs.XDPShield.Test(ethIPPacket([4]byte{203, 0, 113, 9}, [4]byte{10, 0, 0, 1}))
	if err != nil {
		t.Fatalf("XDP test run: %v", err)
	}
	passRet, _, err := xobjs.XDPShield.Test(ethIPPacket([4]byte{198, 51, 100, 7}, [4]byte{10, 0, 0, 1}))
	if err != nil {
		t.Fatalf("XDP test run: %v", err)
	}
	const xdpDrop, xdpPass = 1, 2
	if dropRet != xdpDrop {
		t.Errorf("a blocked source returned %d, want XDP_DROP", dropRet)
	}
	if passRet != xdpPass {
		t.Errorf("a fresh source returned %d, want XDP_PASS", passRet)
	}

	proof := map[string]any{
		"xray_object":          len(embeddedObject),
		"xdp_object":           len(embeddedXDPObject),
		"xray_programs_loaded": len(spec.Programs),
		"xdp_programs_loaded":  len(xspec.Programs),
		"iast_events":          seen,
		"xdp_blocked_drop":     dropRet == xdpDrop,
		"xdp_fresh_pass":       passRet == xdpPass,
		"verifier_errors":      0,
	}
	raw, _ := json.Marshal(proof)
	fmt.Printf("HARNESS-RESULT %s\n", raw)
}

// ethIPPacket builds a minimal Ethernet+IPv4 header for an XDP test run.
func ethIPPacket(src, dst [4]byte) []byte {
	p := make([]byte, 14+20)
	binary.BigEndian.PutUint16(p[12:14], 0x0800)
	ip := p[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], 20)
	ip[8] = 64
	ip[9] = 6
	copy(ip[12:16], src[:])
	copy(ip[16:20], dst[:])
	return p
}
