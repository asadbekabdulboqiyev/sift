//go:build darwin || linux || freebsd || openbsd || netbsd

package authz

import (
	"os"
	"syscall"
)

func lockTicketFile(f *os.File) error   { return syscall.Flock(int(f.Fd()), syscall.LOCK_EX) }
func unlockTicketFile(f *os.File) error { return syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }
