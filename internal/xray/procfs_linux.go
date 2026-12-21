//go:build linux

package xray

// procfs_linux.go - the Linux collector.
//
// It reads only these fixed /proc paths (no user-supplied path ever reaches
// the filesystem), opens no sockets, loads no BPF programs and reads no
// per-process data beyond Sift's own file-descriptor count. A missing file
// (a trimmed container /proc) is an error for that counter, reported as such.

import (
	"fmt"
	"io"
	"os"
	"time"
)

const (
	procNetSNMP    = "/proc/net/snmp"
	procNetNetstat = "/proc/net/netstat"
	procStat       = "/proc/stat"
	procSomaxconn  = "/proc/sys/net/core/somaxconn"
	procFileNR     = "/proc/sys/fs/file-nr"
	procSelfFD     = "/proc/self/fd"
)

// PlatformName names the collector's platform in a verdict.
func PlatformName() string { return "linux" }

// withFile opens one fixed path and hands it to parse.
func withFile[T any](path string, parse func(io.Reader) (T, error)) (T, error) {
	var zero T
	f, err := os.Open(path) // #nosec G304 -- path is a compile-time /proc constant
	if err != nil {
		return zero, err
	}
	defer func() { _ = f.Close() }()
	v, err := parse(f)
	if err != nil {
		return zero, fmt.Errorf("%s: %w", path, err)
	}
	return v, nil
}

type listenPair struct{ overflows, drops uint64 }
type statPair struct{ iowait, ctxt uint64 }
type fdPair struct{ allocated, max uint64 }

func readProcSample() (ProcSample, error) {
	s := ProcSample{At: time.Now()}
	var err error
	if s.TCPRetransSegs, err = withFile(procNetSNMP, parseSNMPRetrans); err != nil {
		return s, err
	}
	listen, err := withFile(procNetNetstat, func(r io.Reader) (listenPair, error) {
		o, d, e := parseNetstatListen(r)
		return listenPair{o, d}, e
	})
	if err != nil {
		return s, err
	}
	s.ListenOverflows, s.ListenDrops = listen.overflows, listen.drops

	stat, err := withFile(procStat, func(r io.Reader) (statPair, error) {
		i, c, e := parseStatCounters(r)
		return statPair{i, c}, e
	})
	if err != nil {
		return s, err
	}
	s.IOWaitJiffies, s.ContextSwitches = stat.iowait, stat.ctxt

	if s.Somaxconn, err = withFile(procSomaxconn, parseScalarInt); err != nil {
		return s, err
	}
	fds, err := withFile(procFileNR, func(r io.Reader) (fdPair, error) {
		a, m, e := parseFileNR(r)
		return fdPair{a, m}, e
	})
	if err != nil {
		return s, err
	}
	s.FDsAllocated, s.FDsMax = fds.allocated, fds.max
	if entries, err := os.ReadDir(procSelfFD); err == nil {
		s.OpenFDs = len(entries)
	}
	return s, nil
}
