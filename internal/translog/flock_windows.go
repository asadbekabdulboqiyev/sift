//go:build windows

package translog

import "os"

// Windows has no flock equivalent in this dependency set. The in-process
// mutex on Log still serializes every writer in this process; concurrent CLI
// processes on Windows are not cross-process serialized.
func lockFile(f *os.File) error   { return nil }
func unlockFile(f *os.File) error { return nil }
