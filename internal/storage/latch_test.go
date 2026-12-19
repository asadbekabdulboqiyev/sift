package storage

// latch_test.go - the shared emergency latch row. Integration: it uses the
// same live-PostgreSQL helper as postgres_test.go and skips without a server.

import (
	"context"
	"testing"
	"time"
)

func TestPostgresControlLatch(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestPG(t)
	t.Cleanup(func() {
		cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = s.pool.Exec(cctx, "DELETE FROM control_latch WHERE id = 'emergency'")
	})

	// A fresh deployment has no row: the zero state, not an error.
	got, err := s.LoadLatch(ctx)
	if err != nil {
		t.Fatalf("LoadLatch empty: %v", err)
	}
	if got.Stopped || got.Reason != "" {
		t.Fatalf("empty latch = %+v, want zero", got)
	}

	saved, err := s.SaveLatch(ctx, ControlLatch{Stopped: true, Reason: "unit test stop"})
	if err != nil {
		t.Fatalf("SaveLatch: %v", err)
	}
	if !saved.Stopped || saved.Reason != "unit test stop" || saved.UpdatedAt.IsZero() {
		t.Fatalf("saved = %+v, want stopped with reason and timestamp", saved)
	}

	loaded, err := s.LoadLatch(ctx)
	if err != nil {
		t.Fatalf("LoadLatch: %v", err)
	}
	if !loaded.Stopped || loaded.Reason != "unit test stop" {
		t.Fatalf("loaded = %+v", loaded)
	}

	// Last writer wins: a reset from another replica overwrites the stop.
	if _, err := s.SaveLatch(ctx, ControlLatch{Stopped: false}); err != nil {
		t.Fatalf("SaveLatch reset: %v", err)
	}
	loaded, err = s.LoadLatch(ctx)
	if err != nil || loaded.Stopped || loaded.Reason != "" {
		t.Fatalf("after reset = %+v, %v", loaded, err)
	}
}
