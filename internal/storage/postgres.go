package storage

// postgres.go — the HA/enterprise Store on PostgreSQL (pgx/v5).
//
// Every statement is parameterized and every query is scoped by tenant_id as
// the first predicate, so a forgotten id can never widen a lookup to another
// tenant. Appends that must be serialized take a transaction-scoped advisory
// lock (authz audit chain) or a row lock on translog_logs (Merkle append), so
// concurrent writers cannot fork the hash chain or the tree.
//
// error mapping: pgx.ErrNoRows -> ErrNotFound, unique violation -> ErrConflict,
// foreign-key violation -> ErrNotFound.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/trustkernel"
)

// PostgresConfig configures the pool. The zero value plus a DSN is valid.
type PostgresConfig struct {
	DSN string
	// MaxConns and MinConns bound the pool; 0 keeps pgx's defaults.
	MaxConns int32
	MinConns int32
	// MaxConnLifetime and MaxConnIdleTime recycle connections; 0 keeps
	// defaults.
	MaxConnLifetime time.Duration
	MaxConnIdleTime time.Duration
}

// PostgresStore is the PostgreSQL-backed Store.
type PostgresStore struct{ pool *pgxpool.Pool }

// OpenPostgres builds the pool and pings once, so a bad DSN fails at startup.
func OpenPostgres(ctx context.Context, cfg PostgresConfig) (*PostgresStore, error) {
	if cfg.DSN == "" {
		return nil, errors.New("storage: empty postgres DSN")
	}
	pc, err := pgxpool.ParseConfig(cfg.DSN)
	if err != nil {
		return nil, fmt.Errorf("storage: parse DSN: %w", err)
	}
	if cfg.MaxConns > 0 {
		pc.MaxConns = cfg.MaxConns
	}
	if cfg.MinConns > 0 {
		pc.MinConns = cfg.MinConns
	}
	if cfg.MaxConnLifetime > 0 {
		pc.MaxConnLifetime = cfg.MaxConnLifetime
	}
	if cfg.MaxConnIdleTime > 0 {
		pc.MaxConnIdleTime = cfg.MaxConnIdleTime
	}
	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		return nil, fmt.Errorf("storage: open pool: %w", err)
	}
	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("storage: ping postgres: %w", err)
	}
	return &PostgresStore{pool: pool}, nil
}

// Close releases the pool.
func (s *PostgresStore) Close() { s.pool.Close() }

// Pool exposes the connection pool for migrations and health checks.
func (s *PostgresStore) Pool() *pgxpool.Pool { return s.pool }

// Migrate applies every *.up.sql file in dir, in lexical order (see migrate.go).
func (s *PostgresStore) Migrate(ctx context.Context, dir fs.FS) error {
	return Migrate(ctx, poolExecer{s.pool}, dir)
}

// poolExecer adapts pgxpool to the migration Execer.
type poolExecer struct{ pool *pgxpool.Pool }

func (p poolExecer) Exec(ctx context.Context, sql string) error {
	_, err := p.pool.Exec(ctx, sql)
	return err
}

// AuditJobs implements Store.
func (s *PostgresStore) AuditJobs() AuditJobStore { return pgJobs{s.pool} }

// Reports implements Store.
func (s *PostgresStore) Reports() ReportStore { return pgReports{s.pool} }

// AuthzAudits implements Store.
func (s *PostgresStore) AuthzAudits() AuthzAuditStore { return pgAuthzAudit{s.pool} }

// TransLogs implements Store.
func (s *PostgresStore) TransLogs() TransLogStore { return pgTransLog{s.pool} }

// mapPGErr translates driver errors into the package sentinels.
func mapPGErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	var pge *pgconn.PgError
	if errors.As(err, &pge) {
		switch pge.Code {
		case "23505": // unique_violation
			return ErrConflict
		case "23503": // foreign_key_violation
			return ErrNotFound
		}
	}
	return err
}

// --- jobs ---

type pgJobs struct{ pool *pgxpool.Pool }

const jobColumns = `id, tenant_id, target_url, mode, state, stages, created_at, updated_at`

func scanJob(row pgx.Row) (AuditJob, error) {
	var j AuditJob
	var stages []byte
	err := row.Scan(&j.ID, &j.TenantID, &j.TargetURL, &j.Mode, &j.State, &stages, &j.CreatedAt, &j.UpdatedAt)
	if err != nil {
		return AuditJob{}, mapPGErr(err)
	}
	j.Stages = stages
	return j, nil
}

func (j pgJobs) Create(ctx context.Context, job AuditJob) (AuditJob, error) {
	if err := job.Validate(); err != nil {
		return AuditJob{}, err
	}
	now := time.Now().UTC()
	if job.CreatedAt.IsZero() {
		job.CreatedAt = now
	}
	if len(job.Stages) == 0 {
		job.Stages = []byte("{}")
	}
	job.UpdatedAt = job.CreatedAt
	row := j.pool.QueryRow(ctx, `INSERT INTO audit_jobs (id, tenant_id, target_url, mode, state, stages, created_at, updated_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING `+jobColumns,
		job.ID, job.TenantID, job.TargetURL, job.Mode, job.State, []byte(job.Stages), job.CreatedAt, job.UpdatedAt)
	return scanJob(row)
}

func (j pgJobs) Get(ctx context.Context, tenant, id string) (AuditJob, error) {
	if _, err := tenantID(tenant); err != nil {
		return AuditJob{}, err
	}
	if !ValidSegment(id) {
		return AuditJob{}, fmt.Errorf("%w: job id %q", ErrInvalidKey, id)
	}
	row := j.pool.QueryRow(ctx, `SELECT `+jobColumns+` FROM audit_jobs WHERE tenant_id=$1 AND id=$2`, tenant, id)
	return scanJob(row)
}

func (j pgJobs) Update(ctx context.Context, job AuditJob) (AuditJob, error) {
	if err := job.Validate(); err != nil {
		return AuditJob{}, err
	}
	// GREATEST keeps UpdatedAt strictly monotonic even with skewed clocks or
	// two updates inside one clock tick.
	if len(job.Stages) == 0 {
		job.Stages = []byte("{}")
	}
	row := j.pool.QueryRow(ctx, `UPDATE audit_jobs
		SET target_url=$3, mode=$4, state=$5, stages=$6,
		    created_at=CASE WHEN $7::timestamptz > created_at THEN $7::timestamptz ELSE created_at END,
		    updated_at=GREATEST(now(), updated_at + interval '1 microsecond')
		WHERE tenant_id=$1 AND id=$2 RETURNING `+jobColumns,
		job.TenantID, job.ID, job.TargetURL, job.Mode, job.State, []byte(job.Stages), job.CreatedAt)
	return scanJob(row)
}

func (j pgJobs) Delete(ctx context.Context, tenant, id string) error {
	if _, err := tenantID(tenant); err != nil {
		return err
	}
	if !ValidSegment(id) {
		return fmt.Errorf("%w: job id %q", ErrInvalidKey, id)
	}
	tag, err := j.pool.Exec(ctx, `DELETE FROM audit_jobs WHERE tenant_id=$1 AND id=$2`, tenant, id)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (j pgJobs) List(ctx context.Context, tenant string, limit int) ([]AuditJob, error) {
	if _, err := tenantID(tenant); err != nil {
		return nil, err
	}
	rows, err := j.pool.Query(ctx, `SELECT `+jobColumns+` FROM audit_jobs WHERE tenant_id=$1 ORDER BY updated_at DESC, id LIMIT $2`,
		tenant, normalizeLimit(limit, 100, 1000))
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()
	var out []AuditJob
	for rows.Next() {
		job, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, job)
	}
	return out, rows.Err()
}

// --- reports ---

type pgReports struct{ pool *pgxpool.Pool }

func (r pgReports) Put(ctx context.Context, rep Report) (Report, error) {
	if err := rep.Validate(); err != nil {
		return Report{}, err
	}
	if rep.CreatedAt.IsZero() {
		rep.CreatedAt = time.Now().UTC()
	}
	if rep.Payload == nil {
		rep.Payload = []byte{}
	}
	_, err := r.pool.Exec(ctx, `INSERT INTO reports (id, tenant_id, kind, name, payload, created_at)
		VALUES ($1,$2,$3,$4,$5,$6)`, rep.ID, rep.TenantID, rep.Kind, rep.Name, rep.Payload, rep.CreatedAt)
	if err != nil {
		return Report{}, mapPGErr(err)
	}
	return rep, nil
}

func (r pgReports) Get(ctx context.Context, tenant, id string) (Report, error) {
	if _, err := tenantID(tenant); err != nil {
		return Report{}, err
	}
	if !ValidSegment(id) {
		return Report{}, fmt.Errorf("%w: report id %q", ErrInvalidKey, id)
	}
	var rep Report
	err := r.pool.QueryRow(ctx, `SELECT id, tenant_id, kind, name, payload, created_at FROM reports WHERE tenant_id=$1 AND id=$2`,
		tenant, id).Scan(&rep.ID, &rep.TenantID, &rep.Kind, &rep.Name, &rep.Payload, &rep.CreatedAt)
	if err != nil {
		return Report{}, mapPGErr(err)
	}
	return rep, nil
}

func (r pgReports) List(ctx context.Context, tenant, kind string, limit int) ([]Report, error) {
	if _, err := tenantID(tenant); err != nil {
		return nil, err
	}
	rows, err := r.pool.Query(ctx, `SELECT id, tenant_id, kind, name, created_at FROM reports
		WHERE tenant_id=$1 AND ($2='' OR kind=$2) ORDER BY created_at DESC, id LIMIT $3`,
		tenant, kind, normalizeLimit(limit, 100, 1000))
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()
	var out []Report
	for rows.Next() {
		var rep Report
		if err := rows.Scan(&rep.ID, &rep.TenantID, &rep.Kind, &rep.Name, &rep.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, rep)
	}
	return out, rows.Err()
}

// --- authz audit ---

type pgAuthzAudit struct{ pool *pgxpool.Pool }

func (a pgAuthzAudit) Append(ctx context.Context, tenant string, e authz.Entry) (authz.Entry, error) {
	if _, err := tenantID(tenant); err != nil {
		return authz.Entry{}, err
	}
	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return authz.Entry{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// One writer per tenant: the advisory lock is held until commit, so the
	// "read last hash, write next" pair cannot interleave.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, tenant); err != nil {
		return authz.Entry{}, err
	}
	var lastSeq int64
	var lastHash string
	err = tx.QueryRow(ctx, `SELECT seq, hash FROM authz_audit WHERE tenant_id=$1 ORDER BY seq DESC LIMIT 1`, tenant).Scan(&lastSeq, &lastHash)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return authz.Entry{}, err
	}
	e.Seq = lastSeq + 1
	e.PrevHash = lastHash
	e.Hash = authz.EntryDigest(e)
	raw, err := json.Marshal(e)
	if err != nil {
		return authz.Entry{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO authz_audit (tenant_id, seq, entry, prev_hash, hash) VALUES ($1,$2,$3,$4,$5)`,
		tenant, e.Seq, raw, e.PrevHash, e.Hash); err != nil {
		return authz.Entry{}, mapPGErr(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return authz.Entry{}, err
	}
	return e, nil
}

func (a pgAuthzAudit) List(ctx context.Context, tenant string, limit int) ([]authz.Entry, error) {
	if _, err := tenantID(tenant); err != nil {
		return nil, err
	}
	rows, err := a.pool.Query(ctx, `SELECT entry FROM authz_audit WHERE tenant_id=$1 ORDER BY seq DESC LIMIT $2`,
		tenant, normalizeLimit(limit, 100, 1000))
	if err != nil {
		return nil, mapPGErr(err)
	}
	defer rows.Close()
	var out []authz.Entry
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var e authz.Entry
		if err := json.Unmarshal(raw, &e); err != nil {
			return nil, fmt.Errorf("storage: decode authz entry: %w", err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Newest first from SQL, chronological to the caller.
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

func (a pgAuthzAudit) Verify(ctx context.Context, tenant string) (int, error) {
	if _, err := tenantID(tenant); err != nil {
		return 0, err
	}
	rows, err := a.pool.Query(ctx, `SELECT seq, prev_hash, hash, entry FROM authz_audit WHERE tenant_id=$1 ORDER BY seq`, tenant)
	if err != nil {
		return 0, mapPGErr(err)
	}
	defer rows.Close()
	var n int
	var prev string
	for rows.Next() {
		var seq int64
		var storedPrev, storedHash string
		var raw []byte
		if err := rows.Scan(&seq, &storedPrev, &storedHash, &raw); err != nil {
			return n, err
		}
		var e authz.Entry
		if err := json.Unmarshal(raw, &e); err != nil {
			return n, fmt.Errorf("storage: decode authz entry: %w", err)
		}
		if seq != int64(n)+1 || storedPrev != prev || storedHash != authz.EntryDigest(e) || e.Hash != storedHash {
			return n, fmt.Errorf("storage: authz audit chain broken at seq %d for tenant %q", seq, tenant)
		}
		prev = storedHash
		n++
	}
	return n, rows.Err()
}

// --- transparency log ---

type pgTransLog struct{ pool *pgxpool.Pool }

func validLog(tenant, logID string) error {
	if _, err := tenantID(tenant); err != nil {
		return err
	}
	if !ValidSegment(logID) {
		return fmt.Errorf("%w: log id %q", ErrInvalidKey, logID)
	}
	return nil
}

func (l pgTransLog) AppendLeaf(ctx context.Context, tenant, logID string, data []byte) (TransLogLeaf, error) {
	if err := validLog(tenant, logID); err != nil {
		return TransLogLeaf{}, err
	}
	if len(data) == 0 {
		return TransLogLeaf{}, errors.New("storage: empty leaf data")
	}
	tx, err := l.pool.Begin(ctx)
	if err != nil {
		return TransLogLeaf{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO translog_logs (tenant_id, log_id, size, peaks) VALUES ($1,$2,0,'{"size":0,"peaks":[]}'::jsonb)
		ON CONFLICT (tenant_id, log_id) DO NOTHING`, tenant, logID); err != nil {
		return TransLogLeaf{}, mapPGErr(err)
	}
	var st merkleState
	var peaks []byte
	if err := tx.QueryRow(ctx, `SELECT size, peaks FROM translog_logs WHERE tenant_id=$1 AND log_id=$2 FOR UPDATE`,
		tenant, logID).Scan(&st.Size, &peaks); err != nil {
		return TransLogLeaf{}, mapPGErr(err)
	}
	if err := json.Unmarshal(peaks, &st); err != nil {
		return TransLogLeaf{}, fmt.Errorf("storage: decode merkle state: %w", err)
	}
	if st.Size < 0 {
		return TransLogLeaf{}, errors.New("storage: negative merkle size")
	}
	hash := trustkernel.LeafHash(data)
	index := st.Size
	now := time.Now().UTC()
	if _, err := tx.Exec(ctx, `INSERT INTO translog_leaves (tenant_id, log_id, idx, leaf_hash, data, appended_at)
		VALUES ($1,$2,$3,$4,$5,$6)`, tenant, logID, index, hash[:], data, now); err != nil {
		return TransLogLeaf{}, mapPGErr(err)
	}
	st.Append(hash)
	stateRaw, err := json.Marshal(st)
	if err != nil {
		return TransLogLeaf{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE translog_logs SET size=$3, peaks=$4, updated_at=now() WHERE tenant_id=$1 AND log_id=$2`,
		tenant, logID, st.Size, stateRaw); err != nil {
		return TransLogLeaf{}, mapPGErr(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return TransLogLeaf{}, err
	}
	return TransLogLeaf{TenantID: tenant, LogID: logID, Index: index, LeafHash: hash[:], Data: data, AppendedAt: now}, nil
}

func (l pgTransLog) Leaf(ctx context.Context, tenant, logID string, index int64) (TransLogLeaf, error) {
	if err := validLog(tenant, logID); err != nil {
		return TransLogLeaf{}, err
	}
	if index < 0 {
		return TransLogLeaf{}, fmt.Errorf("%w: negative index", ErrInvalidKey)
	}
	var out TransLogLeaf
	err := l.pool.QueryRow(ctx, `SELECT tenant_id, log_id, idx, leaf_hash, data, appended_at FROM translog_leaves
		WHERE tenant_id=$1 AND log_id=$2 AND idx=$3`, tenant, logID, index).
		Scan(&out.TenantID, &out.LogID, &out.Index, &out.LeafHash, &out.Data, &out.AppendedAt)
	if err != nil {
		return TransLogLeaf{}, mapPGErr(err)
	}
	var h trustkernel.Hash
	copy(h[:], out.LeafHash)
	if h != trustkernel.LeafHash(out.Data) {
		return TransLogLeaf{}, errors.New("storage: leaf data does not match its hash")
	}
	return out, nil
}

func (l pgTransLog) Size(ctx context.Context, tenant, logID string) (int64, error) {
	if err := validLog(tenant, logID); err != nil {
		return 0, err
	}
	var size int64
	err := l.pool.QueryRow(ctx, `SELECT size FROM translog_logs WHERE tenant_id=$1 AND log_id=$2`, tenant, logID).Scan(&size)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	return size, mapPGErr(err)
}

func (l pgTransLog) Root(ctx context.Context, tenant, logID string) (int64, []byte, error) {
	if err := validLog(tenant, logID); err != nil {
		return 0, nil, err
	}
	var st merkleState
	var peaks []byte
	err := l.pool.QueryRow(ctx, `SELECT size, peaks FROM translog_logs WHERE tenant_id=$1 AND log_id=$2`, tenant, logID).Scan(&st.Size, &peaks)
	if errors.Is(err, pgx.ErrNoRows) {
		root := trustkernel.EmptyRoot()
		return 0, root[:], nil
	}
	if err != nil {
		return 0, nil, mapPGErr(err)
	}
	if err := json.Unmarshal(peaks, &st); err != nil {
		return 0, nil, fmt.Errorf("storage: decode merkle state: %w", err)
	}
	root := st.Root()
	return st.Size, root[:], nil
}

func (l pgTransLog) PutSignedHead(ctx context.Context, h SignedTreeHead) error {
	if err := validLog(h.TenantID, h.LogID); err != nil {
		return err
	}
	if h.TreeSize < 0 || len(h.RootHash) != 32 {
		return fmt.Errorf("%w: malformed tree head", ErrInvalidKey)
	}
	tag, err := l.pool.Exec(ctx, `INSERT INTO translog_heads (tenant_id, log_id, tree_size, root_hash, ts, signature, signer_key)
		VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (tenant_id, log_id, tree_size) DO NOTHING`,
		h.TenantID, h.LogID, h.TreeSize, h.RootHash, h.Timestamp, h.Signature, h.SignerKey)
	if err != nil {
		return mapPGErr(err)
	}
	if tag.RowsAffected() == 0 {
		// Same size: only the identical root may be re-recorded.
		var root []byte
		if err := l.pool.QueryRow(ctx, `SELECT root_hash FROM translog_heads WHERE tenant_id=$1 AND log_id=$2 AND tree_size=$3`,
			h.TenantID, h.LogID, h.TreeSize).Scan(&root); err != nil {
			return mapPGErr(err)
		}
		if string(root) != string(h.RootHash) {
			return ErrConflict
		}
	}
	return nil
}

func (l pgTransLog) LatestSignedHead(ctx context.Context, tenant, logID string) (SignedTreeHead, error) {
	if err := validLog(tenant, logID); err != nil {
		return SignedTreeHead{}, err
	}
	var h SignedTreeHead
	err := l.pool.QueryRow(ctx, `SELECT tenant_id, log_id, tree_size, root_hash, ts, signature, signer_key
		FROM translog_heads WHERE tenant_id=$1 AND log_id=$2 ORDER BY tree_size DESC LIMIT 1`, tenant, logID).
		Scan(&h.TenantID, &h.LogID, &h.TreeSize, &h.RootHash, &h.Timestamp, &h.Signature, &h.SignerKey)
	if err != nil {
		return SignedTreeHead{}, mapPGErr(err)
	}
	return h, nil
}
