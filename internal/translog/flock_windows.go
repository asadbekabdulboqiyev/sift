//go:build windows

package translog

import (
	"os"

	"golang.org/x/sys/windows"
)

// Windows serializes writers with byte-range locks instead of flock.
// LockFileEx is exclusive over one byte of the log file, and separate handles
// conflict even inside one process, so two Open calls (the CLI and the
// dashboard) cannot fork the hash chain. The in-process mutex on Log is still
// required for goroutines sharing one Log value.
func lockFile(f *os.File) error {
	ol := new(windows.Overlapped)
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, ol)
}

func unlockFile(f *os.File) error {
	ol := new(windows.Overlapped)
	return windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, ol)
}
