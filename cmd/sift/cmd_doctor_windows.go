//go:build windows

package main

// checkOpenFiles is not supported on Windows.
func checkOpenFiles() doctorCheck {
	return doctorCheck{Name: "open_files", Status: doctorSkip, Detail: "RLIMIT_NOFILE is not available on Windows"}
}

// checkMemlock is not supported on Windows in this diagnostic.
func checkMemlock() doctorCheck {
	return doctorCheck{Name: "memlock", Status: doctorSkip, Detail: "mlock check is not available on Windows"}
}
