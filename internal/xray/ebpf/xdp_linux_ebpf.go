//go:build linux && ebpf

package ebpf

// xdp_linux_ebpf.go - the Shield XDP datapath.
//
// It loads the embedded xdp_shield.o, attaches the program to a network
// interface and keeps the kernel maps in sync with internal/shield's model.
// The XDP entry is written by internal/shield's Blocklist and rate-limit
// arithmetic, so both sides run the same formula.

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"github.com/asadbekabdulboqiyev/sift/internal/shield"
)

// xdpBlockEntry mirrors struct block_entry in xdp_shield.c.
type xdpBlockEntry struct {
	ExpiresNS uint64
	Reason    uint32
	Rule      uint32
}

// xdpBucket mirrors struct bucket.
type xdpBucket struct {
	TokensMilli uint64
	LastNS      uint64
}

// xdpConfig mirrors struct config.
type xdpConfig struct {
	RateMilliPerSec uint64
	BurstMilli      uint64
	TTLNS           uint64
	Enabled         uint64
}

func init() {
	shield.RegisterKernelFactory("xdp", func(opts shield.KernelOptions) (shield.KernelAttacher, bool) {
		a, err := openXDP(opts)
		if err != nil {
			return nil, false
		}
		return a, true
	})
}

// xdpAttacher is the attached XDP program and its maps.
type xdpAttacher struct {
	objs  xdpObjects
	link  link.Link
	iface string
	mu    sync.Mutex
}

// monotonicNS is CLOCK_MONOTONIC in nanoseconds - the clock bpf_ktime_get_ns
// reads, so block expiry written by userspace lines up with the kernel check.
func monotonicNS() uint64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return uint64(time.Now().UnixNano())
	}
	return uint64(ts.Nano())
}

// openXDP loads the object and attaches it to the interface.
func openXDP(opts shield.KernelOptions) (*xdpAttacher, error) {
	if opts.Interface == "" {
		return nil, fmt.Errorf("xray: --kernel needs --kernel-iface")
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(embeddedXDPObject))
	if err != nil {
		return nil, fmt.Errorf("xray: parse XDP object: %w", err)
	}
	var objs xdpObjects
	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		return nil, fmt.Errorf("xray: load XDP program (need CAP_BPF/CAP_NET_ADMIN): %w", err)
	}
	ifc, err := net.InterfaceByName(opts.Interface)
	if err != nil {
		_ = objs.close()
		return nil, fmt.Errorf("xray: interface %s: %w", opts.Interface, err)
	}
	l, err := link.AttachXDP(link.XDPOptions{Interface: ifc.Index, Program: objs.XDPShield})
	if err != nil {
		_ = objs.close()
		return nil, fmt.Errorf("xray: attach XDP to %s: %w", opts.Interface, err)
	}
	a := &xdpAttacher{objs: objs, link: l, iface: opts.Interface}
	if err := a.ApplyConfig(opts.Config); err != nil {
		_ = a.Close()
		return nil, err
	}
	return a, nil
}

// Status implements shield.KernelAttacher.
func (a *xdpAttacher) Status() string { return "XDP: ACTIVE on " + a.iface }

// Sync implements shield.KernelAttacher: it writes the block entries with a
// kernel-clock expiry.
func (a *xdpAttacher) Sync(blocks []shield.KernelBlock) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := monotonicNS()
	for _, b := range blocks {
		key, ok := shield.IPv4Key(b.IP)
		if !ok {
			continue
		}
		var remaining uint64
		if d := time.Until(b.ExpiresAt); d > 0 {
			remaining = uint64(d)
		}
		val := xdpBlockEntry{ExpiresNS: now + remaining, Reason: 1, Rule: 1}
		if err := a.objs.BlockedIPs.Update(key, val, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("xray: block %s: %w", b.IP, err)
		}
	}
	return nil
}

// ApplyConfig implements shield.KernelAttacher.
func (a *xdpAttacher) ApplyConfig(cfg shield.KernelConfig) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	val := xdpConfig{
		RateMilliPerSec: cfg.RatePerSec * 1000,
		BurstMilli:      cfg.Burst * 1000,
		TTLNS:           uint64(cfg.TTL),
	}
	if cfg.Enabled {
		val.Enabled = 1
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.objs.Config.Update(uint32(0), val, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("xray: write XDP config: %w", err)
	}
	return nil
}

// Stats implements shield.KernelAttacher.
func (a *xdpAttacher) Stats() (shield.KernelStats, error) {
	var out shield.KernelStats
	for idx, dst := range map[uint32]*uint64{0: &out.Passed, 1: &out.BlockedIP, 2: &out.BlockedRate} {
		var v uint64
		if err := a.objs.Stats.Lookup(idx, &v); err != nil {
			return out, fmt.Errorf("xray: read XDP stats: %w", err)
		}
		*dst = v
	}
	return out, nil
}

// Close implements shield.KernelAttacher.
func (a *xdpAttacher) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	var errs []error
	if a.link != nil {
		errs = append(errs, a.link.Close())
		a.link = nil
	}
	errs = append(errs, a.objs.close())
	return errors.Join(errs...)
}
