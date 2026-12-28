//go:build !linux && !darwin && !windows

package memguard

// platformLock has no primitive on this platform; the caller still gets
// deterministic zeroization, and Require turns the missing lock into an error.
func platformLock([]byte) error { return ErrUnsupported }

func platformUnlock([]byte) error { return ErrUnsupported }
