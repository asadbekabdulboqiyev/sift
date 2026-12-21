//go:build linux && ebpf

// Package ebpf is the Linux eBPF sensor of Sift X-Ray.
//
// It is compiled only with `-tags ebpf` on Linux; every other build uses the
// explicit fallback in internal/xray. The probes live in bpf/xray.c and are
// compiled once on a build host (`scripts/build-ebpf.sh`, needs clang with the
// BPF target and nothing else - the tracepoint layouts are defined in the C
// file, so no kernel headers or vmlinux.h are required). The target host needs
// no compiler: it loads the prebuilt object.
//
// Loading needs CAP_BPF/CAP_SYS_ADMIN (or root); without them the factory
// declines and NewProbeCollector falls back with a stated reason.
package ebpf

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"

	"github.com/asadbekabdulboqiyev/sift/internal/xray"
)

// EnvObject is the default location of the prebuilt BPF object.
const EnvObject = "SIFT_EBPF_OBJECT"

func init() {
	xray.RegisterProbeFactory("ebpf", func(opts xray.ProbeOptions) (xray.ProbeCollector, bool) {
		c, err := open(opts)
		if err != nil {
			return nil, false
		}
		return c, true
	})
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

// Collector is the eBPF-backed ProbeCollector.
type Collector struct {
	objs   objects
	links  []link.Link
	reader *ringbuf.Reader
	opts   xray.ProbeOptions
}

// open loads the object and attaches every probe.
func open(opts xray.ProbeOptions) (*Collector, error) {
	objectPath := opts.ObjectPath
	if objectPath == "" {
		objectPath = os.Getenv(EnvObject)
	}
	if objectPath == "" {
		return nil, fmt.Errorf("xray: no BPF object (--ebpf-object or %s); build it with scripts/build-ebpf.sh", EnvObject)
	}
	spec, err := ebpf.LoadCollectionSpec(objectPath)
	if err != nil {
		return nil, fmt.Errorf("xray: load BPF object %s: %w", objectPath, err)
	}
	c := &Collector{opts: opts}
	if err := spec.LoadAndAssign(&c.objs, nil); err != nil {
		_ = c.objs.close()
		var verr *ebpf.VerifierError
		if errors.As(err, &verr) {
			return nil, fmt.Errorf("xray: verifier rejected the probes: %w", verr)
		}
		return nil, fmt.Errorf("xray: load probes (need CAP_BPF/CAP_SYS_ADMIN): %w", err)
	}
	cleanup := func(err error) (*Collector, error) {
		_ = c.Close()
		return nil, err
	}
	attach := func(category, name string, prog *ebpf.Program) error {
		if prog == nil {
			return fmt.Errorf("probe %s/%s is missing from the object", category, name)
		}
		l, err := link.Tracepoint(category, name, prog, nil)
		if err != nil {
			return fmt.Errorf("attach %s/%s: %w", category, name, err)
		}
		c.links = append(c.links, l)
		return nil
	}
	for _, a := range []struct {
		category, name string
		prog           *ebpf.Program
	}{
		{"tcp", "tcp_retransmit_skb", c.objs.TCPRetransmit},
		{"sock", "inet_sock_set_state", c.objs.TCPState},
		{"syscalls", "sys_enter_read", c.objs.ReadEnter},
		{"syscalls", "sys_exit_read", c.objs.ReadExit},
		{"syscalls", "sys_enter_write", c.objs.WriteEnter},
		{"syscalls", "sys_exit_write", c.objs.WriteExit},
		{"syscalls", "sys_enter_futex", c.objs.FutexEnter},
		{"syscalls", "sys_exit_futex", c.objs.FutexExit},
		{"syscalls", "sys_enter_execve", c.objs.Execve},
		{"syscalls", "sys_enter_openat", c.objs.Openat},
	} {
		if err := attach(a.category, a.name, a.prog); err != nil {
			return cleanup(err)
		}
	}
	reader, err := ringbuf.NewReader(c.objs.Events)
	if err != nil {
		return cleanup(fmt.Errorf("xray: open ring buffer: %w", err))
	}
	c.reader = reader
	return c, nil
}

// Name implements xray.ProbeCollector.
func (c *Collector) Name() string { return "ebpf" }

// Status implements xray.ProbeCollector.
func (c *Collector) Status() xray.ProbeStatus {
	return xray.ProbeStatus{Sensor: "ebpf", Active: true, Reason: fmt.Sprintf("%d kernel probes attached", len(c.links))}
}

// Run reads the ring buffer until the context ends. Malformed records are
// skipped: one bad event must not stop the sensor.
func (c *Collector) Run(ctx context.Context, sink func(xray.ProbeEvent)) error {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = c.reader.Close()
		case <-done:
		}
	}()
	defer close(done)
	targets := map[uint32]bool{}
	for _, pid := range c.opts.TargetPIDs {
		targets[pid] = true
	}
	for {
		rec, err := c.reader.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return nil
			}
			return fmt.Errorf("xray: read ring buffer: %w", err)
		}
		ev, err := xray.DecodeEvent(rec.RawSample)
		if err != nil {
			continue
		}
		if len(targets) > 0 && !targets[ev.PID] {
			continue
		}
		sink(ev)
	}
}

// Close implements xray.ProbeCollector.
func (c *Collector) Close() error {
	var errs []error
	if c.reader != nil {
		errs = append(errs, c.reader.Close())
	}
	for _, l := range c.links {
		errs = append(errs, l.Close())
	}
	errs = append(errs, c.objs.close())
	return errors.Join(errs...)
}
