// Package latchsync connects the shared enterprise latch (storage.LatchStore,
// a single row in PostgreSQL) to the in-memory emergency latch of
// internal/guard, and runs the poller that keeps every replica in step.
//
// It is the only package that imports both sides, so guard stays free of
// storage dependencies and storage stays free of process state.
package latchsync

import (
	"context"
	"sync"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/guard"
	"github.com/asadbekabdulboqiyev/sift/internal/storage"
)

// Backend adapts a storage.LatchStore to guard.LatchBackend.
type Backend struct {
	store storage.LatchStore
}

// NewBackend returns nil when store is nil.
func NewBackend(store storage.LatchStore) *Backend {
	if store == nil {
		return nil
	}
	return &Backend{store: store}
}

// LoadLatch implements guard.LatchBackend.
func (b *Backend) LoadLatch(ctx context.Context) (stopped bool, reason string, err error) {
	l, err := b.store.LoadLatch(ctx)
	if err != nil {
		return false, "", err
	}
	return l.Stopped, l.Reason, nil
}

// SaveLatch implements guard.LatchBackend.
func (b *Backend) SaveLatch(ctx context.Context, stopped bool, reason string) error {
	_, err := b.store.SaveLatch(ctx, storage.ControlLatch{Stopped: stopped, Reason: reason})
	return err
}

// Install enables the distributed latch against store and starts the poller.
// The returned stop function cancels the poller, waits for it and uninstalls
// the backend; it is idempotent. With a nil store it does nothing.
func Install(ctx context.Context, store storage.LatchStore, interval time.Duration) (stop func()) {
	backend := NewBackend(store)
	if backend == nil {
		return func() {}
	}
	guard.SetLatchBackend(backend)
	syncCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		guard.RunLatchSync(syncCtx, interval)
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			cancel()
			<-done
			guard.SetLatchBackend(nil)
		})
	}
}
