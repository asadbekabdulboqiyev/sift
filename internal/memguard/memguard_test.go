package memguard

import (
	"bytes"
	"errors"
	"testing"
)

func TestFromBytesCopiesAndLocks(t *testing.T) {
	src := []byte("super-secret-key-material")
	b, err := FromBytes(src)
	if err != nil {
		t.Fatalf("FromBytes: %v", err)
	}
	defer b.Destroy()
	if b.Len() != len(src) {
		t.Fatalf("len = %d", b.Len())
	}
	src[0] = 'X' // the buffer must not alias the caller's slice
	if b.Bytes()[0] != 's' {
		t.Fatalf("buffer aliases the source: %q", b.Bytes())
	}
	// On a normal unprivileged process a few dozen bytes lock fine; if the
	// environment forbids it, the buffer must still zeroize (best effort).
	if platformLock(append([]byte(nil), src...)) == nil {
		if !b.Locked() {
			t.Fatal("lock succeeded in the probe but the buffer reports unlocked")
		}
	}
}

func TestZero(t *testing.T) {
	b := bytes.Repeat([]byte{0xAA}, 64)
	Zero(b)
	if !bytes.Equal(b, make([]byte, 64)) {
		t.Fatalf("Zero left %q", b)
	}
}

func TestDestroyZeroesUnlocksAndIsIdempotent(t *testing.T) {
	b, err := FromBytes([]byte("break-glass-share"))
	if err != nil {
		t.Fatal(err)
	}
	ptr := b.Bytes() // aliases the buffer, like a careless caller
	b.Destroy()
	b.Destroy() // idempotent
	if b.Len() != 0 {
		t.Fatalf("len after Destroy = %d", b.Len())
	}
	if b.Locked() {
		t.Fatal("still locked after Destroy")
	}
	if !bytes.Equal(ptr, make([]byte, len("break-glass-share"))) {
		t.Fatalf("Destroy did not zero the underlying memory: %q", ptr)
	}
	defer func() {
		if recover() == nil {
			t.Fatal("Bytes after Destroy did not panic")
		}
	}()
	_ = b.Bytes()
}

// fakeLock forces a lock failure to exercise the Require policy.
func fakeLock(t *testing.T) {
	t.Helper()
	prev := lockFn
	lockFn = func([]byte) error { return errors.New("simulated mlock failure") }
	t.Cleanup(func() { lockFn = prev })
}

func TestLockFailureIsBestEffortByDefault(t *testing.T) {
	fakeLock(t)
	prev := Require
	Require = false
	t.Cleanup(func() { Require = prev })
	b, err := FromBytes([]byte("k"))
	if err != nil {
		t.Fatalf("best-effort lock failed the caller: %v", err)
	}
	defer b.Destroy()
	if b.Locked() {
		t.Fatal("reports locked after a failed lock")
	}
}

func TestLockFailureIsFatalWhenRequired(t *testing.T) {
	fakeLock(t)
	prev := Require
	Require = true
	t.Cleanup(func() { Require = prev })
	if _, err := FromBytes([]byte("k")); err == nil {
		t.Fatal("Require did not surface the lock failure")
	}
}

func TestLockUnlockHelpers(t *testing.T) {
	b := make([]byte, 32)
	if err := Lock(b); err != nil {
		t.Skipf("mlock not permitted in this environment: %v", err)
	}
	Zero(b)
	if err := Unlock(b); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	if err := Lock(nil); err != nil {
		t.Fatalf("Lock(nil) = %v", err)
	}
}
