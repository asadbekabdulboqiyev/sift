//go:build windows

package memguard

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// platformLock pins b in the process working set with VirtualLock.
func platformLock(b []byte) error {
	return windows.VirtualLock(uintptr(unsafe.Pointer(&b[0])), uintptr(len(b))) // #nosec G103 -- the pointer is the caller's own buffer.
}

// platformUnlock releases the VirtualLock.
func platformUnlock(b []byte) error {
	return windows.VirtualUnlock(uintptr(unsafe.Pointer(&b[0])), uintptr(len(b))) // #nosec G103 -- the pointer is the caller's own buffer.
}
