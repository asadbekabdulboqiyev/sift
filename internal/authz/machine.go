package authz

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// MachineID returns a deterministic, best-effort stable host fingerprint.
// Format: MACH-<16 hex chars> (prefix of SHA-256 over stable attributes).
func MachineID() string {
	parts := stableMachineParts()
	h := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return "MACH-" + hex.EncodeToString(h[:8])
}

func stableMachineParts() []string {
	var parts []string
	parts = append(parts, "os="+runtime.GOOS, "arch="+runtime.GOARCH)
	if host, err := os.Hostname(); err == nil && strings.TrimSpace(host) != "" {
		parts = append(parts, "host="+strings.ToLower(strings.TrimSpace(host)))
	}
	for _, v := range platformMachineIDs() {
		if v = strings.TrimSpace(v); v != "" {
			parts = append(parts, "id="+v)
		}
	}
	for _, v := range cpuHints() {
		if v = strings.TrimSpace(v); v != "" {
			parts = append(parts, "cpu="+v)
		}
	}
	if len(parts) == 2 { // only os/arch
		parts = append(parts, "fallback=unknown")
	}
	return parts
}

func platformMachineIDs() []string {
	switch runtime.GOOS {
	case "darwin":
		return darwinMachineIDs()
	case "linux":
		return linuxMachineIDs()
	case "windows":
		return windowsMachineIDs()
	default:
		return nil
	}
}

func darwinMachineIDs() []string {
	var out []string
	// IOPlatformUUID (stable across OS reinstalls on same hardware)
	if v := commandOutput("ioreg", "-rd1", "-c", "IOPlatformExpertDevice"); v != "" {
		for _, line := range strings.Split(v, "\n") {
			if strings.Contains(line, "IOPlatformUUID") {
				if _, val, ok := strings.Cut(line, "="); ok {
					val = strings.TrimSpace(strings.Trim(val, `"`))
					val = strings.TrimSpace(val)
					if val != "" {
						out = append(out, val)
					}
				}
			}
		}
	}
	// Hardware UUID via system_profiler as fallback
	if len(out) == 0 {
		if v := commandOutput("system_profiler", "SPHardwareDataType"); v != "" {
			for _, line := range strings.Split(v, "\n") {
				if strings.Contains(line, "Hardware UUID") {
					if _, val, ok := strings.Cut(line, ":"); ok {
						val = strings.TrimSpace(val)
						if val != "" {
							out = append(out, val)
						}
					}
				}
			}
		}
	}
	return out
}

func linuxMachineIDs() []string {
	var out []string
	for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		b, err := os.ReadFile(p)
		if err == nil {
			if v := strings.TrimSpace(string(b)); v != "" {
				out = append(out, v)
			}
		}
	}
	// DMI product UUID (best effort)
	for _, p := range []string{"/sys/class/dmi/id/product_uuid", "/sys/class/dmi/id/board_serial"} {
		b, err := os.ReadFile(p)
		if err == nil {
			v := strings.TrimSpace(string(b))
			if v != "" && !strings.EqualFold(v, "unknown") {
				out = append(out, v)
			}
		}
	}
	return out
}

func windowsMachineIDs() []string {
	var out []string
	if v := commandOutput("wmic", "csproduct", "get", "UUID"); v != "" {
		for _, line := range strings.Split(v, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.EqualFold(line, "UUID") {
				continue
			}
			out = append(out, line)
		}
	}
	return out
}

func cpuHints() []string {
	switch runtime.GOOS {
	case "darwin":
		var out []string
		if v := commandOutput("sysctl", "-n", "machdep.cpu.brand_string"); v != "" {
			out = append(out, v)
		}
		if v := commandOutput("sysctl", "-n", "hw.model"); v != "" {
			out = append(out, v)
		}
		return out
	case "linux":
		b, err := os.ReadFile("/proc/cpuinfo")
		if err != nil {
			return nil
		}
		var out []string
		for _, line := range strings.Split(string(b), "\n") {
			lower := strings.ToLower(line)
			if strings.HasPrefix(lower, "model name") || strings.HasPrefix(lower, "hardware") || strings.HasPrefix(lower, "vendor_id") {
				if _, val, ok := strings.Cut(line, ":"); ok {
					val = strings.TrimSpace(val)
					if val != "" {
						out = append(out, val)
					}
				}
			}
			if len(out) >= 2 {
				break
			}
		}
		return out
	default:
		return nil
	}
}

func commandOutput(name string, args ...string) string {
	cmd := exec.Command(name, args...)
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
