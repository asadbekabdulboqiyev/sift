package support

// diagnose.go - the deterministic error classifier and safe auto-repair.
//
// Rules read structured evidence (error-log lines, doctor checks, file facts,
// resource limits) and emit a Diagnosis with the exact remediation advice. An
// auto-repair only ever touches local files (permissions, stale locks, a
// quarantined corrupt state file); anything needing privileges is advice.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// FileFact is one file the diagnostics looked at.
type FileFact struct {
	Path    string
	Mode    os.FileMode
	Size    int64
	ModTime time.Time
	Content []byte
}

// Limits is what the process may use (0 = unknown).
type Limits struct {
	NoFileSoft  uint64
	NoFileHard  uint64
	MemlockSoft uint64
	MemlockHard uint64
	CapBPF      bool
}

// Check is one doctor result.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"` // PASS, WARN, FAIL
	Detail string `json:"detail"`
}

// Input is everything the classifier reads; tests build it directly.
type Input struct {
	ErrorLog []string
	Checks   []Check
	Files    []FileFact
	Limits   Limits
	Now      time.Time
	PIDAlive func(pid int) bool
}

// Repair is an auto-repair action.
type Repair struct {
	Description string       `json:"description"`
	Action      func() error `json:"-"`
}

// Diagnosis is one classified problem.
type Diagnosis struct {
	ID         string `json:"id"`
	Severity   string `json:"severity"` // critical, high, medium, low
	Title      string `json:"title"`
	Evidence   string `json:"evidence,omitempty"`
	Advice     string `json:"advice,omitempty"`
	Repairable bool   `json:"repairable"`
	repair     *Repair
}

// RepairAction returns the repair action, or nil.
func (d Diagnosis) RepairAction() *Repair { return d.repair }

// RepairOutcome is the result of one auto-repair.
type RepairOutcome struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	OK          bool   `json:"ok"`
	Error       string `json:"error,omitempty"`
}

// AutoRepair executes every repairable diagnosis (never a destructive one).
func AutoRepair(ds []Diagnosis) []RepairOutcome {
	var out []RepairOutcome
	for _, d := range ds {
		if d.repair == nil {
			continue
		}
		o := RepairOutcome{ID: d.ID, Description: d.repair.Description}
		if err := d.repair.Action(); err != nil {
			o.Error = err.Error()
		} else {
			o.OK = true
		}
		out = append(out, o)
	}
	return out
}

const staleAge = time.Hour

// Diagnose classifies the evidence. Output order is stable: severity desc, id.
func Diagnose(in Input) []Diagnosis {
	if in.Now.IsZero() {
		in.Now = time.Now()
	}
	if in.PIDAlive == nil {
		in.PIDAlive = pidAlive
	}
	log := strings.ToLower(strings.Join(in.ErrorLog, "\n"))
	var out []Diagnosis

	// 1. File-descriptor exhaustion.
	if strings.Contains(log, "too many open files") || strings.Contains(log, "emfile") ||
		in.Limits.NoFileSoft > 0 && in.Limits.NoFileSoft < 1024 || checkFailed(in.Checks, "nofile", "ulimit", "fd") {
		out = append(out, Diagnosis{
			ID: "fd-exhaustion", Severity: "critical",
			Title:    "File descriptor exhaustion",
			Evidence: evidenceLine(in.ErrorLog, "too many open files", "emfile"),
			Advice: "Raise the limit for the service, not just the shell:\n" +
				"  ulimit -n 65536\n" +
				"  # systemd unit: LimitNOFILE=65536\n" +
				"  # sysctl fs.file-max=2097152 (host wide)\n" +
				"Then restart the Sift component. The soft limit is " + itoa64(in.Limits.NoFileSoft) + ".",
		})
	}

	// 2. Signing/TLS key permission drift.
	bySeverity := map[string][]Diagnosis{}
	for _, f := range in.Files {
		base := strings.ToLower(filepath.Base(f.Path))
		isKey := strings.HasSuffix(base, ".pem") || strings.HasSuffix(base, ".key") || strings.HasSuffix(base, ".lic") || strings.Contains(base, "certificate-key")
		if isKey && f.Mode.Perm()&0o077 != 0 {
			path := f.Path
			bySeverity["high"] = append(bySeverity["high"], Diagnosis{
				ID: "key-permission-drift", Severity: "high",
				Title:    "Signing key is readable by others",
				Evidence: fmt.Sprintf("%s has mode %04o", path, f.Mode.Perm()),
				Advice:   "chmod 600 " + path,
				repair:   &Repair{Description: "chmod 600 " + path, Action: func() error { return os.Chmod(path, 0o600) }},
			})
		}
	}

	// 3. Stale lock/PID files, 4. corrupt state.
	for _, f := range in.Files {
		base := strings.ToLower(filepath.Base(f.Path))
		if strings.HasSuffix(base, ".pid") || strings.HasSuffix(base, ".lock") {
			pid, _ := strconv.Atoi(strings.TrimSpace(string(f.Content)))
			stale := in.Now.Sub(f.ModTime) > staleAge || (pid > 0 && !in.PIDAlive(pid))
			if stale {
				path := f.Path
				bySeverity["medium"] = append(bySeverity["medium"], Diagnosis{
					ID: "stale-lock", Severity: "medium",
					Title:    "Stale lock or PID file",
					Evidence: fmt.Sprintf("%s (pid %d, %s old)", path, pid, in.Now.Sub(f.ModTime).Round(time.Minute)),
					Advice:   "rm " + path + " (only if no Sift process is running)",
					repair:   &Repair{Description: "remove " + path, Action: func() error { return os.Remove(path) }},
				})
			}
		}
		if strings.HasSuffix(base, ".json") && len(f.Content) > 0 && !json.Valid(f.Content) {
			path, content := f.Path, f.Content
			quarantine := path + ".corrupt-" + in.Now.UTC().Format("20060102T150405")
			bySeverity["high"] = append(bySeverity["high"], Diagnosis{
				ID: "corrupt-state", Severity: "high",
				Title:    "Corrupted local state file",
				Evidence: fmt.Sprintf("%s is not valid JSON (%d bytes)", path, len(content)),
				Advice:   "Quarantine and rebuild: mv " + path + " " + quarantine + "; Sift recreates the default state.",
				repair:   &Repair{Description: "quarantine " + path, Action: func() error { return os.Rename(path, quarantine) }},
			})
		}
	}

	// 5. CAP_BPF / memlock.
	if !in.Limits.CapBPF && (strings.Contains(log, "operation not permitted") && (strings.Contains(log, "bpf") || strings.Contains(log, "perf_event"))) ||
		checkFailed(in.Checks, "bpf", "memlock", "cap") {
		out = append(out, Diagnosis{
			ID: "bpf-capability", Severity: "medium",
			Title:    "eBPF privileges are missing (Sift falls back to /proc)",
			Evidence: evidenceLine(in.ErrorLog, "operation not permitted"),
			Advice: "Grant the binary the capabilities it needs:\n" +
				"  sudo setcap cap_bpf,cap_perfmon,cap_net_admin+ep $(command -v Sift)\n" +
				"  # memlock: ulimit -l unlimited (or systemd LimitMEMLOCK=infinity)\n" +
				"  sudo sysctl -w kernel.unprivileged_bpf_disabled=0\n" +
				"Sift keeps working without them: the kernel sensor reports EBPF: FALLBACK.",
		})
	}

	for sev := range bySeverity {
		out = append(out, bySeverity[sev]...)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if rank(out[i].Severity) != rank(out[j].Severity) {
			return rank(out[i].Severity) > rank(out[j].Severity)
		}
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		return out[i].Evidence < out[j].Evidence
	})
	return out
}

func rank(s string) int {
	switch s {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	}
	return 1
}

func itoa64(v uint64) string {
	if v == 0 {
		return "unknown"
	}
	return strconv.FormatUint(v, 10)
}

func checkFailed(checks []Check, needles ...string) bool {
	for _, c := range checks {
		if strings.EqualFold(c.Status, "PASS") {
			continue
		}
		name := strings.ToLower(c.Name)
		for _, n := range needles {
			if strings.Contains(name, n) {
				return true
			}
		}
	}
	return false
}

func evidenceLine(lines []string, needles ...string) string {
	for _, line := range lines {
		lower := strings.ToLower(line)
		for _, n := range needles {
			if strings.Contains(lower, n) {
				if len(line) > 200 {
					line = line[:200] + "…"
				}
				return line
			}
		}
	}
	return ""
}

// pidAlive reports whether a process with pid exists (best effort, portable).
func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return p.Signal(syscall.Signal(0)) == nil
}

// InspectHome reads the Sift home into an Input: small files (state, keys,
// locks) with their modes, no secrets printed.
func InspectHome(home string, now time.Time) (Input, error) {
	in := Input{Now: now}
	if strings.TrimSpace(home) == "" {
		return in, nil
	}
	err := filepath.WalkDir(home, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable entries are skipped, not fatal
		}
		if d.IsDir() {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil || info.Size() > 256<<10 {
			return nil
		}
		fact := FileFact{Path: path, Mode: info.Mode(), Size: info.Size(), ModTime: info.ModTime()}
		base := strings.ToLower(d.Name())
		if strings.HasSuffix(base, ".json") || strings.HasSuffix(base, ".pid") || strings.HasSuffix(base, ".lock") {
			fact.Content, _ = os.ReadFile(path) // #nosec G304,G122 -- fixed walk under SIFT_HOME
		}
		in.Files = append(in.Files, fact)
		return nil
	})
	return in, err
}
