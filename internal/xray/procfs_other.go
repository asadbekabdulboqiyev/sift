//go:build !linux

package xray

// procfs_other.go - the Darwin/Windows fallback.
//
// There is no /proc outside Linux, so the collector reports nothing rather
// than guessing: the deep analysis degrades to an explicit "unavailable on
// this platform" verdict, and the load test itself is unaffected.

import "runtime"

// PlatformName names the collector's platform in a verdict.
func PlatformName() string { return runtime.GOOS }

func readProcSample() (ProcSample, error) {
	return ProcSample{}, ErrProcUnsupported
}
