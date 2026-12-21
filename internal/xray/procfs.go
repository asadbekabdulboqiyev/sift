package xray

// procfs.go - the kernel counter model and its parsers.
//
// The Linux collector reads fixed /proc files (procfs_linux.go); everything
// here is platform-neutral and testable from a reader: the raw counter model,
// the saturating delta between two samples, and one parser per file. On a
// platform without /proc the collector reports errProcUnsupported and the deep
// analysis degrades to "unavailable with a reason" - never to fabricated
// numbers.

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// ErrProcUnsupported is returned on a platform without Linux /proc.
var ErrProcUnsupported = errors.New("xray: kernel counters need Linux /proc; this platform reports none")

// ProcSample is one cumulative reading of the kernel counters.
type ProcSample struct {
	At              time.Time
	TCPRetransSegs  uint64
	ListenOverflows uint64
	ListenDrops     uint64
	Somaxconn       int
	IOWaitJiffies   uint64
	ContextSwitches uint64
	FDsAllocated    uint64
	FDsMax          uint64
	OpenFDs         int
}

// ProcDelta is the interval change between two samples: the per-second
// pressure a correlation can be computed over.
type ProcDelta struct {
	TCPRetransSegs  uint64  `json:"tcp_retrans_segs"`
	ListenOverflows uint64  `json:"listen_overflows"`
	ListenDrops     uint64  `json:"listen_drops"`
	IOWaitJiffies   uint64  `json:"iowait_jiffies"`
	ContextSwitches uint64  `json:"context_switches"`
	OpenFDs         int     `json:"open_fds"`
	FDUsedPct       float64 `json:"fd_used_pct"`
	Somaxconn       int     `json:"somaxconn"`
}

// IsZero reports whether nothing changed (the first sample, or an idle second).
func (d ProcDelta) IsZero() bool { return d == ProcDelta{} }

// subSat is a saturating unsigned subtraction: a counter reset (reboot,
// namespace change) must not wrap to a huge positive delta.
func subSat(cur, prev uint64) uint64 {
	if cur < prev {
		return 0
	}
	return cur - prev
}

// Delta returns the change from prev to s.
func (s ProcSample) Delta(prev ProcSample) ProcDelta {
	d := ProcDelta{
		TCPRetransSegs:  subSat(s.TCPRetransSegs, prev.TCPRetransSegs),
		ListenOverflows: subSat(s.ListenOverflows, prev.ListenOverflows),
		ListenDrops:     subSat(s.ListenDrops, prev.ListenDrops),
		IOWaitJiffies:   subSat(s.IOWaitJiffies, prev.IOWaitJiffies),
		ContextSwitches: subSat(s.ContextSwitches, prev.ContextSwitches),
		OpenFDs:         s.OpenFDs,
		Somaxconn:       s.Somaxconn,
	}
	if s.FDsMax > 0 {
		d.FDUsedPct = 100 * float64(s.FDsAllocated) / float64(s.FDsMax)
	}
	return d
}

// ProcCollector turns cumulative reads into interval deltas.
type ProcCollector struct {
	prev ProcSample
	have bool
}

// NewProcCollector returns a collector with no previous sample.
func NewProcCollector() *ProcCollector { return &ProcCollector{} }

// Sample reads the counters and returns the delta since the previous call.
// The first call returns a zero delta (there is nothing to subtract yet).
func (c *ProcCollector) Sample() (ProcDelta, ProcSample, error) {
	s, err := readProcSample()
	if err != nil {
		return ProcDelta{}, ProcSample{}, err
	}
	if !c.have {
		c.prev, c.have = s, true
		return ProcDelta{}, s, nil
	}
	d := s.Delta(c.prev)
	c.prev = s
	return d, s, nil
}

// -----------------------------------------------------------------------------
// Parsers (pure; one per /proc file)
// -----------------------------------------------------------------------------

// columnOf returns the index of name in a whitespace-separated header line.
func columnOf(header []string, name string) (int, error) {
	for i, h := range header {
		if h == name {
			return i, nil
		}
	}
	return 0, fmt.Errorf("column %q not found", name)
}

// parseSNMPColumn reads a two-line /proc/net/snmp style file: a header line
// prefixed with section, then its values.
func parseSNMPColumn(r io.Reader, section string, names ...string) (map[string]uint64, error) {
	out := map[string]uint64{}
	sc := bufio.NewScanner(r)
	var header []string
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 || fields[0] != section+":" {
			continue
		}
		fields = fields[1:]
		if header == nil {
			header = fields
			continue
		}
		for _, name := range names {
			idx, err := columnOf(header, name)
			if err != nil {
				return nil, err
			}
			if idx >= len(fields) {
				return nil, fmt.Errorf("%s: %s has no value at column %d", section, name, idx)
			}
			v, err := strconv.ParseUint(fields[idx], 10, 64)
			if err != nil {
				return nil, fmt.Errorf("%s %s: %w", section, name, err)
			}
			out[name] = v
		}
		return out, nil
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("section %s not found", section)
}

// parseSNMPRetrans returns Tcp:RetransSegs from /proc/net/snmp.
func parseSNMPRetrans(r io.Reader) (uint64, error) {
	m, err := parseSNMPColumn(r, "Tcp", "RetransSegs")
	return m["RetransSegs"], err
}

// parseNetstatListen returns TcpExt:ListenOverflows and ListenDrops from
// /proc/net/netstat.
func parseNetstatListen(r io.Reader) (overflows, drops uint64, err error) {
	m, err := parseSNMPColumn(r, "TcpExt", "ListenOverflows", "ListenDrops")
	if err != nil {
		return 0, 0, err
	}
	return m["ListenOverflows"], m["ListenDrops"], nil
}

// parseStatCounters returns the aggregate iowait jiffies and the context
// switch count from /proc/stat.
func parseStatCounters(r io.Reader) (iowait, ctxt uint64, err error) {
	sc := bufio.NewScanner(r)
	sawCPU := false
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "cpu":
			// user nice system idle iowait irq softirq steal ...
			if len(fields) < 6 {
				return 0, 0, fmt.Errorf("cpu line has %d fields", len(fields))
			}
			iowait, err = strconv.ParseUint(fields[5], 10, 64)
			if err != nil {
				return 0, 0, err
			}
			sawCPU = true
		case "ctxt":
			if len(fields) < 2 {
				continue
			}
			ctxt, err = strconv.ParseUint(fields[1], 10, 64)
			if err != nil {
				return 0, 0, err
			}
		}
	}
	if err := sc.Err(); err != nil {
		return 0, 0, err
	}
	if !sawCPU {
		return 0, 0, fmt.Errorf("no aggregate cpu line")
	}
	return iowait, ctxt, nil
}

// parseFileNR returns the allocated and maximum file handles from
// /proc/sys/fs/file-nr ("allocated  unused  max").
func parseFileNR(r io.Reader) (allocated, max uint64, err error) {
	fields, err := readFields(r)
	if err != nil {
		return 0, 0, err
	}
	if len(fields) < 3 {
		return 0, 0, fmt.Errorf("file-nr has %d fields, want 3", len(fields))
	}
	allocated, err = strconv.ParseUint(fields[0], 10, 64)
	if err != nil {
		return 0, 0, err
	}
	max, err = strconv.ParseUint(fields[2], 10, 64)
	return allocated, max, err
}

// parseScalarInt reads one integer (somaxconn and friends).
func parseScalarInt(r io.Reader) (int, error) {
	fields, err := readFields(r)
	if err != nil {
		return 0, err
	}
	if len(fields) == 0 {
		return 0, fmt.Errorf("empty value")
	}
	v, err := strconv.Atoi(fields[0])
	if err != nil {
		return 0, err
	}
	return v, nil
}

func readFields(r io.Reader) ([]string, error) {
	data, err := io.ReadAll(io.LimitReader(r, 64<<10))
	if err != nil {
		return nil, err
	}
	return strings.Fields(string(data)), nil
}
