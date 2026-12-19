package storage

// latch.go - the shared emergency latch.
//
// The emergency stop is a process-wide atomic in internal/guard: refusing a
// dial costs one load. In an HA deployment every sift-dashboard / sift-master
// replica must obey the same stop, so the latch is mirrored into the
// enterprise database and polled back by each replica (see internal/latchsync
// and guard.RunLatchSync). One row, id = 'emergency', is the whole state: the
// last writer wins, which is exactly the semantics of a kill switch.
//
// The table is created lazily with CREATE TABLE IF NOT EXISTS so an existing
// deployment picks the feature up without a migration step; the same DDL is
// also kept in migrations/0002_control_latch.up.sql for greenfield installs.

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
)

// ControlLatch is the deployment-wide emergency-stop state.
type ControlLatch struct {
	Stopped   bool      `json:"stopped"`
	Reason    string    `json:"reason,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

// LatchStore persists the shared emergency latch. Implementations must be
// safe for concurrent use: every replica of a deployment reads and writes it.
type LatchStore interface {
	LoadLatch(ctx context.Context) (ControlLatch, error)
	SaveLatch(ctx context.Context, l ControlLatch) (ControlLatch, error)
}

// controlLatchDDL is the one-row latch table.
const controlLatchDDL = `
CREATE TABLE IF NOT EXISTS control_latch (
    id         text PRIMARY KEY,
    stopped    boolean NOT NULL DEFAULT false,
    reason     text NOT NULL DEFAULT '',
    updated_at timestamptz NOT NULL DEFAULT now()
)`

// latchSchemaReady caches a successful DDL run; a failure is retried on the
// next call instead of being cached forever.
var latchSchemaReady atomic.Bool

// ensureLatchSchema creates the latch table once per process.
func (s *PostgresStore) ensureLatchSchema(ctx context.Context) error {
	if latchSchemaReady.Load() {
		return nil
	}
	if _, err := s.pool.Exec(ctx, controlLatchDDL); err != nil {
		return fmt.Errorf("storage: ensure control latch table: %w", err)
	}
	latchSchemaReady.Store(true)
	return nil
}

// LoadLatch reads the shared latch. A missing row is the zero state
// (not stopped), never an error: a fresh deployment has no latch yet.
func (s *PostgresStore) LoadLatch(ctx context.Context) (ControlLatch, error) {
	if err := s.ensureLatchSchema(ctx); err != nil {
		return ControlLatch{}, err
	}
	var l ControlLatch
	err := s.pool.QueryRow(ctx,
		`SELECT stopped, reason, updated_at FROM control_latch WHERE id = 'emergency'`).
		Scan(&l.Stopped, &l.Reason, &l.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ControlLatch{}, nil
	}
	if err != nil {
		return ControlLatch{}, fmt.Errorf("storage: load control latch: %w", err)
	}
	return l, nil
}

// SaveLatch writes the shared latch and returns the stored row (with the
// database timestamp).
func (s *PostgresStore) SaveLatch(ctx context.Context, l ControlLatch) (ControlLatch, error) {
	if err := s.ensureLatchSchema(ctx); err != nil {
		return ControlLatch{}, err
	}
	err := s.pool.QueryRow(ctx, `
INSERT INTO control_latch (id, stopped, reason, updated_at)
VALUES ('emergency', $1, $2, now())
ON CONFLICT (id) DO UPDATE
SET stopped = EXCLUDED.stopped, reason = EXCLUDED.reason, updated_at = now()
RETURNING stopped, reason, updated_at`, l.Stopped, l.Reason).
		Scan(&l.Stopped, &l.Reason, &l.UpdatedAt)
	if err != nil {
		return ControlLatch{}, fmt.Errorf("storage: save control latch: %w", err)
	}
	return l, nil
}

// compile-time check: the enterprise store persists the latch.
var _ LatchStore = (*PostgresStore)(nil)
