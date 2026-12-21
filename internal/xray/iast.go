package xray

// iast.go - runtime exploit signals from kernel events.
//
// During an authorized pentest or logic-fuzz run, an unexpected shell spawn or
// a read of a credential file inside the target host is proof that a payload
// reached the kernel, not a guess from an HTTP response. The rules are exact
// names and path fragments, so the same events always produce the same
// alerts; nothing is scored by a model.

import (
	"path"
	"sort"
	"strconv"
	"strings"
)

// IASTAlert is one runtime exploitation signal.
type IASTAlert struct {
	Severity string `json:"severity"` // high, medium, low
	Kind     string `json:"kind"`     // process-spawn, sensitive-file
	PID      uint32 `json:"pid"`
	Comm     string `json:"comm,omitempty"`
	Path     string `json:"path"`
	Why      string `json:"why"`
}

// spawnRules names binaries whose spawn inside a target is an exploit signal.
var spawnRules = map[string]struct{ severity, why string }{
	"/bin/sh":       {"high", "interactive shell spawned"},
	"sh":            {"high", "interactive shell spawned"},
	"/bin/bash":     {"high", "shell spawned"},
	"bash":          {"high", "shell spawned"},
	"/usr/bin/curl": {"high", "network download from the target"},
	"curl":          {"high", "network download from the target"},
	"/usr/bin/wget": {"high", "network download from the target"},
	"wget":          {"high", "network download from the target"},
	"/bin/nc":       {"high", "netcat (reverse/bind shell)"},
	"nc":            {"high", "netcat (reverse/bind shell)"},
	"ncat":          {"high", "netcat (reverse/bind shell)"},
	"python":        {"medium", "scripting interpreter spawned"},
	"python3":       {"medium", "scripting interpreter spawned"},
	"perl":          {"medium", "scripting interpreter spawned"},
}

// fileRules are the sensitive paths an exploited process reaches for.
var fileRules = []struct{ needle, severity, why string }{
	{"/etc/shadow", "high", "local credential store"},
	{"/etc/passwd", "medium", "account database"},
	{"/proc/self/environ", "medium", "process environment (secrets)"},
	{"id_rsa", "high", "SSH private key"},
	{".aws/credentials", "high", "cloud credentials"},
	{"kubeconfig", "medium", "cluster credentials"},
	{".ssh/", "medium", "SSH material"},
	{".env", "medium", "application secrets"},
}

// IASTAlertFor classifies one event. ok is false when the event is routine.
func IASTAlertFor(ev ProbeEvent) (IASTAlert, bool) {
	switch ev.Kind {
	case ProbeExecve:
		target := strings.TrimSpace(ev.Path)
		if target == "" {
			return IASTAlert{}, false
		}
		for _, name := range []string{target, path.Base(target)} {
			if rule, ok := spawnRules[name]; ok {
				return IASTAlert{
					Severity: rule.severity, Kind: "process-spawn", PID: ev.PID,
					Comm: ev.Comm, Path: target, Why: rule.why,
				}, true
			}
		}
	case ProbeOpenat:
		target := strings.TrimSpace(ev.Path)
		if target == "" {
			return IASTAlert{}, false
		}
		for _, rule := range fileRules {
			if strings.Contains(target, rule.needle) {
				return IASTAlert{
					Severity: rule.severity, Kind: "sensitive-file", PID: ev.PID,
					Comm: ev.Comm, Path: target, Why: rule.why,
				}, true
			}
		}
	}
	return IASTAlert{}, false
}

// IASTAlerts classifies a batch, deduplicated by (kind, pid, path) and capped.
func IASTAlerts(events []ProbeEvent) []IASTAlert {
	seen := map[string]bool{}
	var out []IASTAlert
	for _, ev := range events {
		alert, ok := IASTAlertFor(ev)
		if !ok {
			continue
		}
		key := alert.Kind + "|" + alert.Path + "|" + strconv.FormatUint(uint64(alert.PID), 10)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, alert)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return severityRank(out[i].Severity) > severityRank(out[j].Severity)
		}
		if out[i].PID != out[j].PID {
			return out[i].PID < out[j].PID
		}
		return out[i].Path < out[j].Path
	})
	const maxAlerts = 32
	if len(out) > maxAlerts {
		out = out[:maxAlerts]
	}
	return out
}

func severityRank(s string) int {
	switch s {
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}
