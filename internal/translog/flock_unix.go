//go:build !windows

package translog

import (
	"os"

	"golang.org/x/sys/unix"
)

// lockFile takes an exclusive advisory lock on the log file for one Append or
// Refresh. The in-process mutex on Log is still required: flock is tied to the
// open file description, so two Open calls inside one process are not
// serialized by flock alone. Together they cover both dashboard goroutines and
// a concurrently running CLI appending to the same log.
func lockFile(f *os.File) error {
	return unix.Flock(int(f.Fd()), unix.LOCK_EX)
}

func unlockFile(f *os.File) error {
	return unix.Flock(int(f.Fd()), unix.LOCK_UN)
}
