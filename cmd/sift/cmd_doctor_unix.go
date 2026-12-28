//go:build unix

package main

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

const (
	doctorOpenFilesPass = 65535
	doctorOpenFilesWarn = 1024
)

// checkOpenFiles reports the soft RLIMIT_NOFILE limit.
func checkOpenFiles() doctorCheck {
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &lim); err != nil {
		return doctorCheck{Name: "open_files", Status: doctorWarn, Detail: fmt.Sprintf("getrlimit: %v", err)}
	}
	cur := lim.Cur
	// macOS can report RLIM_INFINITY; treat as pass.
	if cur == unix.RLIM_INFINITY {
		return doctorCheck{Name: "open_files", Status: doctorPass, Detail: "unlimited (RLIM_INFINITY)"}
	}
	switch {
	case cur >= doctorOpenFilesPass:
		return doctorCheck{Name: "open_files", Status: doctorPass, Detail: fmt.Sprintf("%d (limit ok)", cur)}
	case cur >= doctorOpenFilesWarn:
		return doctorCheck{Name: "open_files", Status: doctorWarn, Detail: fmt.Sprintf("%d (>= %d but below recommended %d; raise with 'ulimit -n %d')", cur, doctorOpenFilesWarn, doctorOpenFilesPass, doctorOpenFilesPass)}
	default:
		return doctorCheck{Name: "open_files", Status: doctorFail, Detail: fmt.Sprintf("%d (below minimum %d; raise with 'ulimit -n %d')", cur, doctorOpenFilesWarn, doctorOpenFilesPass)}
	}
}

// checkMemlock attempts to mlock one page to verify the process can lock
// memory (needed for secret-handling hardening in some deployments).
func checkMemlock() doctorCheck {
	pageSize := os.Getpagesize()
	if pageSize <= 0 {
		pageSize = 4096
	}
	buf := make([]byte, pageSize)
	if err := unix.Mlock(buf); err != nil {
		// EPERM/ENOMEM mean the limit/capability is missing; warn, never fail.
		return doctorCheck{
			Name:   "memlock",
			Status: doctorWarn,
			Detail: fmt.Sprintf("mlock(1 page) failed: %v (needs CAP_IPC_LOCK or higher RLIMIT_MEMLOCK)", err),
		}
	}
	_ = unix.Munlock(buf)
	return doctorCheck{Name: "memlock", Status: doctorPass, Detail: fmt.Sprintf("mlock/munlock ok (%d byte page)", pageSize)}
}
