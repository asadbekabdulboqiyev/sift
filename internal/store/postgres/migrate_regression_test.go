package postgres

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// TestMigrateWithSingleConnectionPool is the S-02 regression: Migrate holds a
// dedicated pooled connection for the advisory lock. If applyMigration asks
// the pool for a *second* connection, a pool sized to one connection deadlocks
// (the repro failed at "begin: context deadline exceeded").
//
// A fresh schema is used instead of a fresh database: CREATE DATABASE is not
// always permitted, and on an already-migrated database Migrate would be a
// no-op, so the deadlock would not be exercised at all. search_path isolates
// this test from the shared database used by the other integration tests.
func TestMigrateWithSingleConnectionPool(t *testing.T) {
	baseDSN := testDSN()
	setupCtx, setupCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer setupCancel()

	// A normal pool creates and drops the isolated namespace.
	admin, err := Open(setupCtx, baseDSN)
	if err != nil {
		t.Skipf("postgres unreachable at %q: %v", baseDSN, err)
	}
	// Only characters valid in an unquoted SQL identifier are used here.
	schema := fmt.Sprintf("sift_migrate_%d", time.Now().UnixNano())
	if _, err := admin.pool.Exec(setupCtx, `CREATE SCHEMA `+schema); err != nil {
		_ = admin.Close()
		t.Skipf("cannot create isolated schema %s: %v", schema, err)
	}
	// Drop before closing: t.Cleanup runs after the test's defer db.Close().
	t.Cleanup(func() {
		if _, err := admin.pool.Exec(context.Background(), `DROP SCHEMA IF EXISTS `+schema+` CASCADE`); err != nil {
			t.Logf("cleanup schema %s: %v", schema, err)
		}
		_ = admin.Close()
	})

	// Same DSN, but a one-connection pool and the isolated search_path.
	cfg, err := pgxpool.ParseConfig(baseDSN)
	if err != nil {
		t.Fatalf("parse test DSN: %v", err)
	}
	cfg.MaxConns = 1
	cfg.MinConns = 1
	if cfg.ConnConfig.RuntimeParams == nil {
		cfg.ConnConfig.RuntimeParams = make(map[string]string)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema

	pool, err := pgxpool.NewWithConfig(setupCtx, cfg)
	if err != nil {
		t.Fatalf("create single-connection pool: %v", err)
	}
	db := &DB{pool: pool}
	defer func() { _ = db.Close() }()

	if got := pool.Config().MaxConns; got != 1 {
		t.Fatalf("MaxConns = %d, want 1 (test setup is broken)", got)
	}

	// The repro's timeout: a deadlocked second Acquire must show up here.
	migrateCtx, migrateCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer migrateCancel()
	if err := db.Migrate(migrateCtx); err != nil {
		t.Fatalf("Migrate with pool_max_conns=1: %v", err)
	}

	var versions int
	if err := admin.pool.QueryRow(setupCtx,
		`SELECT count(*) FROM `+schema+`.schema_migrations WHERE version = $1`, "0001_init",
	).Scan(&versions); err != nil {
		t.Fatalf("count schema_migrations: %v", err)
	}
	if versions != 1 {
		t.Fatalf("schema_migrations rows for 0001_init = %d, want 1", versions)
	}
	var tables int
	if err := admin.pool.QueryRow(setupCtx,
		`SELECT count(*) FROM information_schema.tables WHERE table_schema = $1 AND table_name = $2`,
		schema, "tenants",
	).Scan(&tables); err != nil {
		t.Fatalf("count tenants table: %v", err)
	}
	if tables != 1 {
		t.Fatalf("tenants tables in %s = %d, want 1 (migration was a no-op)", schema, tables)
	}

	// A no-op rerun must also work with a single connection.
	if err := db.Migrate(migrateCtx); err != nil {
		t.Fatalf("second Migrate with pool_max_conns=1: %v", err)
	}
}

// migrationTestTx is a minimal pgx.Tx double: the unused methods are inherited
// from the nil embedded interface and are never called by applyMigration.
type migrationTestTx struct {
	pgx.Tx
	execs      []string
	execArgs   [][]any
	committed  bool
	rolledBack bool
}

func (tx *migrationTestTx) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	tx.execs = append(tx.execs, sql)
	tx.execArgs = append(tx.execArgs, args)
	return pgconn.CommandTag{}, nil
}

func (tx *migrationTestTx) Commit(context.Context) error {
	tx.committed = true
	return nil
}

func (tx *migrationTestTx) Rollback(context.Context) error {
	tx.rolledBack = true
	return nil
}

type migrationTestConn struct {
	tx     *migrationTestTx
	begins int
}

func (c *migrationTestConn) Begin(context.Context) (pgx.Tx, error) {
	c.begins++
	return c.tx, nil
}

// TestApplyMigrationUsesSuppliedConnection pins the logic behind the fix
// without a database: the migration transaction must start on the connection
// that already holds the advisory lock, never on a second pool connection.
func TestApplyMigrationUsesSuppliedConnection(t *testing.T) {
	conn := &migrationTestConn{tx: &migrationTestTx{}}
	m := migration{version: "0001_init", sql: "CREATE TABLE t (id TEXT);"}

	if err := applyMigration(context.Background(), conn, m); err != nil {
		t.Fatalf("applyMigration: %v", err)
	}
	if conn.begins != 1 {
		t.Fatalf("Begin calls = %d, want 1 on the supplied connection", conn.begins)
	}
	if len(conn.tx.execs) != 2 {
		t.Fatalf("Exec calls = %d, want 2 (DDL + version insert)", len(conn.tx.execs))
	}
	if !strings.Contains(conn.tx.execs[0], m.sql) {
		t.Errorf("first Exec = %q, want the migration SQL", conn.tx.execs[0])
	}
	if !strings.Contains(conn.tx.execs[1], "INSERT INTO schema_migrations") {
		t.Errorf("second Exec = %q, want the version insert", conn.tx.execs[1])
	}
	if len(conn.tx.execArgs[1]) != 1 || conn.tx.execArgs[1][0] != m.version {
		t.Errorf("version insert args = %v, want [%s]", conn.tx.execArgs[1], m.version)
	}
	if !conn.tx.committed {
		t.Error("transaction was not committed")
	}
	// The deferred Rollback after Commit is intentional in production (pgx
	// returns ErrTxClosed and ignores it), so it is not an error here.
}
