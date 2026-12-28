// Package memguard pins secret buffers in RAM and wipes them
// deterministically.
//
// A buffer is locked with mlock(2)/VirtualLock so the operating system cannot
// page it to swap or include it in a core dump of ordinary memory, and it is
// zeroed before it is released. Locking is best effort by default (an
// unprivileged process has a small locked-memory limit); callers that must not
// continue unlocked check the error or set Require.
//
// The zeroization contract: Zero overwrites every byte and keeps the buffer
// alive past the writes (runtime.KeepAlive), so the compiler cannot elide
// them. Destroy zeroes first, then unlocks. A destroyed buffer is empty and
// further use panics on index access rather than returning stale secrets.
package memguard

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
)

// ErrUnsupported is returned on platforms without a memory-locking primitive.
var ErrUnsupported = errors.New("memguard: memory locking is not supported on this platform")

// ErrDestroyed is returned when a destroyed buffer is used again.
var ErrDestroyed = errors.New("memguard: buffer already destroyed")

// lockFn and unlockFn are the platform primitives; tests replace them to
// exercise the failure paths without depending on RLIMIT_MEMLOCK.
var (
	lockFn   = platformLock
	unlockFn = platformUnlock
)

// Require makes a failed lock fatal for Buffer values created after it is set:
// a deployment that must never run with swappable key material refuses
// instead of continuing unlocked. Off by default so ordinary processes still
// work under a low RLIMIT_MEMLOCK.
var Require bool

// Buffer is a byte slice whose memory is locked and zeroed on Destroy.
type Buffer struct {
	mu     sync.Mutex
	buf    []byte
	locked bool
	dead   bool
}

// New allocates n zero bytes and locks them.
func New(n int) (*Buffer, error) {
	if n < 0 {
		return nil, fmt.Errorf("memguard: negative size %d", n)
	}
	b := &Buffer{buf: make([]byte, n)}
	if err := b.lock(); err != nil {
		return nil, err
	}
	return b, nil
}

// FromBytes copies src into a locked buffer. The source is not modified.
func FromBytes(src []byte) (*Buffer, error) {
	if len(src) == 0 {
		return New(0)
	}
	b, err := New(len(src))
	if err != nil {
		return nil, err
	}
	copy(b.buf, src)
	return b, nil
}

func (b *Buffer) lock() error {
	if len(b.buf) == 0 {
		return nil
	}
	if err := lockFn(b.buf); err != nil {
		if Require {
			return fmt.Errorf("memguard: lock %d bytes: %w", len(b.buf), err)
		}
		return nil // best effort: the buffer still gets zeroed
	}
	b.locked = true
	return nil
}

// Bytes returns the locked buffer for reading or writing. The returned slice
// aliases it: do not retain it past Destroy.
func (b *Buffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.dead {
		panic(ErrDestroyed)
	}
	return b.buf
}

// Len reports the buffer length (0 after Destroy).
func (b *Buffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.buf)
}

// Locked reports whether the operating system locked the memory.
func (b *Buffer) Locked() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.locked
}

// Destroy zeroes the contents, unlocks the memory and marks the buffer dead.
// It is idempotent.
func (b *Buffer) Destroy() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.dead {
		return
	}
	Zero(b.buf)
	if b.locked {
		_ = unlockFn(b.buf)
		b.locked = false
	}
	b.buf = nil
	b.dead = true
}

// Zero overwrites every byte of b with zero and keeps it alive so the writes
// cannot be optimized away.
func Zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}

// Lock pins b in memory (mlock/VirtualLock).
func Lock(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	return lockFn(b)
}

// Unlock releases a previous Lock.
func Unlock(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	return unlockFn(b)
}
