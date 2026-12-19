//go:build linux || darwin

package memguard

import "golang.org/x/sys/unix"

// platformLock pins b in RAM with mlock(2): the kernel cannot swap it out or
// drop it from a core dump of ordinary pages.
func platformLock(b []byte) error {
	return unix.Mlock(b)
}

// platformUnlock releases the mlock.
func platformUnlock(b []byte) error {
	return unix.Munlock(b)
}
