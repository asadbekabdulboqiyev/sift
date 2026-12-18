package storage

// migrate.go — the schema migration runner.
//
// Migrations are plain SQL files in migrations/ at the repository root. The
// runner is deliberately small and deterministic: it reads every *.up.sql file
// from the supplied fs.FS, sorts by name, and executes each one in order. The
// files are written idempotently (CREATE TABLE IF NOT EXISTS), so re-running is
// a no-op and no bookkeeping table can drift from reality. *.down.sql files are
// never executed automatically; they exist for an explicit rollback.

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"sort"
)

// Execer is the subset of a database handle the runner needs. *pgxpool.Pool
// is adapted to it by poolExecer in postgres.go; tests use a recorder.
type Execer interface {
	Exec(ctx context.Context, sql string) error
}

// Migrate applies every *.up.sql file in dir in lexical order.
func Migrate(ctx context.Context, ex Execer, dir fs.FS) error {
	if ex == nil {
		return errors.New("storage: migrate: nil execer")
	}
	if dir == nil {
		return errors.New("storage: migrate: nil migration source")
	}
	names, err := fs.Glob(dir, "*.up.sql")
	if err != nil {
		return fmt.Errorf("storage: migrate: list migrations: %w", err)
	}
	if len(names) == 0 {
		return errors.New("storage: migrate: no *.up.sql files found")
	}
	sort.Strings(names)
	for _, name := range names {
		raw, err := fs.ReadFile(dir, name)
		if err != nil {
			return fmt.Errorf("storage: migrate: read %s: %w", name, err)
		}
		if len(raw) == 0 {
			return fmt.Errorf("storage: migrate: %s is empty", name)
		}
		if err := ex.Exec(ctx, string(raw)); err != nil {
			return fmt.Errorf("storage: migrate: apply %s: %w", name, err)
		}
	}
	return nil
}
