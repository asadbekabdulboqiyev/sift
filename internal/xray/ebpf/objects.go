//go:build ebpf

package ebpf

// objects.go - the object contract shared by the Linux loader and its test.
//
// This file compiles wherever the `ebpf` tag is set (the loader itself is
// Linux-only), so the embedded object can be validated against these exact
// names on any development machine - the test reflects over the struct tags.

import (
	_ "embed"
	"errors"

	"github.com/cilium/ebpf"
)

// EnvObject overrides the embedded BPF object at run time.
const EnvObject = "SIFT_EBPF_OBJECT"

// embeddedObject is the probe object compiled from bpf/xray.c by
// scripts/build-ebpf.sh. It is checked in so a target host never needs clang,
// LLVM or kernel headers; --ebpf-object (or SIFT_EBPF_OBJECT) can still point
// at a locally rebuilt one.
//
//go:embed bpf/xray.o
var embeddedObject []byte

// embeddedXDPObject is the Shield datapath (bpf/xdp_shield.c), compiled the
// same way.
//
//go:embed bpf/xdp_shield.o
var embeddedXDPObject []byte

// xdpObjects names the maps and program of xdp_shield.c.
type xdpObjects struct {
	BlockedIPs *ebpf.Map     `ebpf:"blocked_ips"`
	RateLimit  *ebpf.Map     `ebpf:"rate_limit"`
	Config     *ebpf.Map     `ebpf:"config"`
	Stats      *ebpf.Map     `ebpf:"stats"`
	XDPShield  *ebpf.Program `ebpf:"xdp_shield"`
}

// close releases the XDP maps and program.
//
//nolint:unused // called by the Linux-only loader; unused when linting this file alone on another platform.
func (o *xdpObjects) close() error {
	var errs []error
	for _, m := range []*ebpf.Map{o.BlockedIPs, o.RateLimit, o.Config, o.Stats} {
		if m != nil {
			errs = append(errs, m.Close())
		}
	}
	if o.XDPShield != nil {
		errs = append(errs, o.XDPShield.Close())
	}
	return errors.Join(errs...)
}

// objects names the maps and programs declared in bpf/xray.c. The ebpf struct
// tags must match the C names exactly.
type objects struct {
	Events       *ebpf.Map `ebpf:"events"`
	ConnectStart *ebpf.Map `ebpf:"connect_start"`
	ConnectHist  *ebpf.Map `ebpf:"connect_hist"`
	ReadStart    *ebpf.Map `ebpf:"read_start"`
	WriteStart   *ebpf.Map `ebpf:"write_start"`
	FutexStart   *ebpf.Map `ebpf:"futex_start"`

	TCPRetransmit *ebpf.Program `ebpf:"handle_tcp_retransmit"`
	TCPState      *ebpf.Program `ebpf:"handle_tcp_state"`
	ReadEnter     *ebpf.Program `ebpf:"handle_read_enter"`
	ReadExit      *ebpf.Program `ebpf:"handle_read_exit"`
	WriteEnter    *ebpf.Program `ebpf:"handle_write_enter"`
	WriteExit     *ebpf.Program `ebpf:"handle_write_exit"`
	FutexEnter    *ebpf.Program `ebpf:"handle_futex_enter"`
	FutexExit     *ebpf.Program `ebpf:"handle_futex_exit"`
	Execve        *ebpf.Program `ebpf:"handle_execve"`
	Openat        *ebpf.Program `ebpf:"handle_openat"`
}

// close releases every map and program the object loaded.
//
//nolint:unused // called by the Linux-only loader; unused when linting this file alone on another platform.
func (o *objects) close() error {
	var errs []error
	for _, m := range []*ebpf.Map{o.Events, o.ConnectStart, o.ConnectHist, o.ReadStart, o.WriteStart, o.FutexStart} {
		if m != nil {
			errs = append(errs, m.Close())
		}
	}
	for _, p := range []*ebpf.Program{
		o.TCPRetransmit, o.TCPState, o.ReadEnter, o.ReadExit, o.WriteEnter,
		o.WriteExit, o.FutexEnter, o.FutexExit, o.Execve, o.Openat,
	} {
		if p != nil {
			errs = append(errs, p.Close())
		}
	}
	return errors.Join(errs...)
}
