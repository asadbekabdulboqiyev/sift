package shield

// kernel_factory.go - the XDP datapath contract.
//
// Same pattern as the X-Ray sensor: the Linux loader (internal/xray/ebpf,
// `linux && ebpf`) registers a factory at init, and every other build gets an
// explicit fallback. `sift shield --kernel` therefore never breaks a build and
// never pretends the NIC is filtering when it is not.

import (
	"fmt"
	"runtime"
)

// KernelOptions configures the XDP datapath.
type KernelOptions struct {
	// Interface is the network interface to attach to (required).
	Interface string
	// Config is the rate-limit and block TTL configuration.
	Config KernelConfig
}

// KernelStats is the XDP counter snapshot.
type KernelStats struct {
	Passed      uint64 `json:"passed"`
	BlockedIP   uint64 `json:"blocked_ip"`
	BlockedRate uint64 `json:"blocked_rate"`
}

// KernelAttacher is the datapath contract implemented by the XDP loader.
type KernelAttacher interface {
	// Status is the one-line state ("XDP: ACTIVE on en0" / "XDP: FALLBACK (...)").
	Status() string
	// Sync pushes blocks into blocked_ips.
	Sync(blocks []KernelBlock) error
	// ApplyConfig writes the rate-limit configuration.
	ApplyConfig(cfg KernelConfig) error
	// Stats reads the counters.
	Stats() (KernelStats, error)
	// Close detaches and releases the maps.
	Close() error
}

// KernelFactory builds an attacher; ok=false means "cannot run here".
type KernelFactory func(KernelOptions) (KernelAttacher, bool)

var kernelFactories []struct {
	name    string
	factory KernelFactory
}

// RegisterKernelFactory lets the tagged XDP loader add itself.
func RegisterKernelFactory(name string, f KernelFactory) {
	for i := range kernelFactories {
		if kernelFactories[i].name == name {
			kernelFactories[i].factory = f
			return
		}
	}
	kernelFactories = append(kernelFactories, struct {
		name    string
		factory KernelFactory
	}{name, f})
}

// NewKernelAttacher returns the best available attacher or the fallback.
func NewKernelAttacher(opts KernelOptions) KernelAttacher {
	for _, entry := range kernelFactories {
		if a, ok := entry.factory(opts); ok && a != nil {
			return a
		}
	}
	return fallbackKernel{opts: opts}
}

// fallbackKernel reports why the NIC is not filtering.
type fallbackKernel struct{ opts KernelOptions }

func (fallbackKernel) Status() string {
	reason := "XDP datapath is not compiled into this build (build with -tags ebpf on Linux)"
	if runtime.GOOS != "linux" {
		reason = "XDP requires Linux; this build runs on " + runtime.GOOS
	}
	return "XDP: FALLBACK (" + reason + ")"
}

func (fallbackKernel) Sync([]KernelBlock) error       { return nil }
func (fallbackKernel) ApplyConfig(KernelConfig) error { return nil }
func (fallbackKernel) Stats() (KernelStats, error) {
	return KernelStats{}, fmt.Errorf("shield kernel: no XDP datapath")
}
func (fallbackKernel) Close() error { return nil }
