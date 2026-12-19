package latchsync

// latchsync_test.go - the storage-to-guard adapter and the installed poller.

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/guard"
	"github.com/asadbekabdulboqiyev/sift/internal/storage"
)

// fakeStore is an in-memory storage.LatchStore.
type fakeStore struct {
	mu   sync.Mutex
	cur  storage.ControlLatch
	save int
}

func (f *fakeStore) LoadLatch(context.Context) (storage.ControlLatch, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cur, nil
}

func (f *fakeStore) SaveLatch(_ context.Context, l storage.ControlLatch) (storage.ControlLatch, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cur = l
	f.save++
	return l, nil
}

func (f *fakeStore) set(stopped bool, reason string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cur = storage.ControlLatch{Stopped: stopped, Reason: reason}
}

func TestBackendAdaptsStorageLatch(t *testing.T) {
	store := &fakeStore{}
	b := NewBackend(store)
	if b == nil {
		t.Fatal("NewBackend returned nil for a store")
	}
	if err := b.SaveLatch(context.Background(), true, "why"); err != nil {
		t.Fatalf("SaveLatch: %v", err)
	}
	stopped, reason, err := b.LoadLatch(context.Background())
	if err != nil || !stopped || reason != "why" {
		t.Fatalf("LoadLatch = %v, %q, %v", stopped, reason, err)
	}
	if NewBackend(nil) != nil {
		t.Fatal("NewBackend(nil) should be nil")
	}
	if stop := Install(context.Background(), nil, time.Second); stop == nil {
		t.Fatal("Install(nil store) must return a no-op stop, not nil")
	} else {
		stop()
	}
}

func TestInstallPollsSharedLatch(t *testing.T) {
	guard.ResetEmergencyStop()
	t.Cleanup(func() {
		guard.ResetEmergencyStop()
		guard.SetLatchBackend(nil)
	})

	store := &fakeStore{}
	store.set(true, "replica A")
	stop := Install(context.Background(), store, 5*time.Millisecond)

	deadline := time.Now().Add(3 * time.Second)
	for !guard.EmergencyLatched() {
		if time.Now().After(deadline) {
			stop()
			t.Fatal("installed poller never applied the shared stop")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := guard.EmergencyReason(); got != "replica A" {
		t.Fatalf("reason = %q", got)
	}

	store.set(false, "")
	for guard.EmergencyLatched() {
		if time.Now().After(deadline) {
			stop()
			t.Fatal("installed poller never applied the shared reset")
		}
		time.Sleep(5 * time.Millisecond)
	}
	stop()
	stop() // idempotent
	if guard.LatchSyncEnabled() {
		t.Fatal("stop did not uninstall the backend")
	}
}
