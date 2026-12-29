// Package drift detects attack-surface drift between a signed baseline and a
// fresh scan, and provides the persistent schedule core a cron/interval loop
// (dashboard or master) calls.
//
// A Surface is the normalized, comparable summary of one scan. Compare emits
// deterministic alerts for newly exposed endpoints and ports, TLS downgrades,
// new CVEs and new findings. Engine.Tick runs only when the schedule is due,
// persists its state atomically, and fans the alerts out through an Emitter;
// it deliberately contains no timer loop so it is testable with a fake clock.
package drift

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// MaxStateBytes bounds every file this package reads.
const MaxStateBytes = 16 << 20

// Surface is the comparable summary of one scan.
type Surface struct {
	Endpoints   []string  `json:"endpoints,omitempty"`
	Ports       []int     `json:"ports,omitempty"`
	TLSCiphers  []string  `json:"tls_ciphers,omitempty"`
	Findings    []string  `json:"findings,omitempty"`
	CVEs        []string  `json:"cves,omitempty"`
	GeneratedAt time.Time `json:"generated_at,omitempty"`
}

// Normalize sorts and de-duplicates every list so two equal surfaces are
// byte-equal after normalization.
func (s Surface) Normalize() Surface {
	s.Endpoints = sortedSet(s.Endpoints, strings.TrimSpace)
	s.TLSCiphers = sortedSet(s.TLSCiphers, strings.ToUpper)
	s.Findings = sortedSet(s.Findings, strings.TrimSpace)
	s.CVEs = sortedSet(s.CVEs, strings.ToUpper)
	ports := map[int]bool{}
	for _, p := range s.Ports {
		if p > 0 && p <= 65535 {
			ports[p] = true
		}
	}
	s.Ports = s.Ports[:0]
	for p := range ports {
		s.Ports = append(s.Ports, p)
	}
	sort.Ints(s.Ports)
	return s
}

func sortedSet(in []string, norm func(string) string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range in {
		v = norm(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// Digest is the SHA-256 of the normalized surface's JSON.
func (s Surface) Digest() string {
	raw, _ := json.Marshal(s.Normalize())
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Baseline is a signed (by the caller) reference surface stored on disk.
type Baseline struct {
	Surface   Surface   `json:"surface"`
	Signature string    `json:"signature,omitempty"`
	SignedAt  time.Time `json:"signed_at,omitempty"`
}

// LoadBaseline reads a baseline JSON file.
func LoadBaseline(path string) (*Baseline, error) {
	raw, err := readBounded(path)
	if err != nil {
		return nil, err
	}
	var b Baseline
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, fmt.Errorf("drift: parse baseline %s: %w", path, err)
	}
	return &b, nil
}

// Save writes the baseline atomically with 0600 permissions.
func (b Baseline) Save(path string) error {
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(path, raw, 0o600)
}

// Alert is one drift finding.
type Alert struct {
	Kind     string `json:"kind"`
	Severity string `json:"severity"`
	Detail   string `json:"detail"`
}

// Alert kinds.
const (
	KindNewEndpoint  = "new_endpoint"
	KindNewPort      = "new_port"
	KindTLSDowngrade = "tls_downgrade"
	KindNewCVE       = "new_cve"
	KindNewFinding   = "new_finding"
)

// Compare reports what appeared or weakened between base and current. It is
// deterministic: sorted by kind, then detail. Nothing new means no alerts.
func Compare(base, current Surface) []Alert {
	base, current = base.Normalize(), current.Normalize()
	var alerts []Alert
	for _, ep := range missing(base.Endpoints, current.Endpoints) {
		alerts = append(alerts, Alert{Kind: KindNewEndpoint, Severity: "high", Detail: ep})
	}
	basePorts := map[int]bool{}
	for _, p := range base.Ports {
		basePorts[p] = true
	}
	for _, p := range current.Ports {
		if !basePorts[p] {
			alerts = append(alerts, Alert{Kind: KindNewPort, Severity: "high", Detail: fmt.Sprintf("%d/tcp", p)})
		}
	}
	baseRank, curRank := tlsRank(base.TLSCiphers), tlsRank(current.TLSCiphers)
	if curRank > baseRank {
		alerts = append(alerts, Alert{
			Kind:     KindTLSDowngrade,
			Severity: "high",
			Detail:   fmt.Sprintf("weakest cipher %s -> %s", weakest(base.TLSCiphers), weakest(current.TLSCiphers)),
		})
	}
	for _, c := range missing(base.CVEs, current.CVEs) {
		alerts = append(alerts, Alert{Kind: KindNewCVE, Severity: "critical", Detail: c})
	}
	for _, f := range missing(base.Findings, current.Findings) {
		alerts = append(alerts, Alert{Kind: KindNewFinding, Severity: "medium", Detail: f})
	}
	sort.Slice(alerts, func(i, j int) bool {
		if alerts[i].Kind != alerts[j].Kind {
			return alerts[i].Kind < alerts[j].Kind
		}
		return alerts[i].Detail < alerts[j].Detail
	})
	return alerts
}

// missing returns the items of next that are not in prev (both normalized).
func missing(prev, next []string) []string {
	seen := map[string]bool{}
	for _, v := range prev {
		seen[v] = true
	}
	var out []string
	for _, v := range next {
		if !seen[v] {
			out = append(out, v)
		}
	}
	return out
}

// cipherRank scores one cipher name: 0 is strongest (TLS 1.3 AEAD), higher is
// weaker. Unknown names rank with their class's default.
func cipherRank(name string) int {
	n := strings.ToUpper(name)
	switch {
	case strings.HasPrefix(n, "TLS_AES_") || strings.HasPrefix(n, "TLS_CHACHA20_"):
		return 0 // TLS 1.3
	case strings.Contains(n, "CHACHA20"):
		return 1
	case strings.Contains(n, "GCM"):
		return 1
	case strings.Contains(n, "CBC"):
		return 2
	case strings.Contains(n, "RC4"), strings.Contains(n, "3DES"), strings.Contains(n, "DES_CBC"),
		strings.Contains(n, "NULL"), strings.Contains(n, "EXPORT"), strings.Contains(n, "MD5"), n == "":
		return 3
	default:
		return 2
	}
}

// tlsRank is the weakest cipher's rank; an empty set ranks 0 (nothing to
// downgrade).
func tlsRank(ciphers []string) int {
	worst := 0
	for _, c := range ciphers {
		if r := cipherRank(c); r > worst {
			worst = r
		}
	}
	return worst
}

func weakest(ciphers []string) string {
	worst := 0
	name := "none"
	for _, c := range ciphers {
		if r := cipherRank(c); r >= worst {
			worst, name = r, c
		}
	}
	return name
}

// Emitter receives drift alerts. Implementations may bridge to the SIEM
// dispatcher or an authorizationing connector.
type Emitter interface {
	Emit(ctx context.Context, alerts []Alert) error
}

// EmitterFunc adapts a function to Emitter.
type EmitterFunc func(ctx context.Context, alerts []Alert) error

// Emit calls f.
func (f EmitterFunc) Emit(ctx context.Context, alerts []Alert) error { return f(ctx, alerts) }

// MultiEmitter fans out to every emitter and never stops early: one broken
// destination must not silence the others.
type MultiEmitter []Emitter

// Emit runs every emitter and joins their errors.
func (m MultiEmitter) Emit(ctx context.Context, alerts []Alert) error {
	var errs []error
	for _, e := range m {
		if e == nil {
			continue
		}
		if err := e.Emit(ctx, alerts); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Schedule is a fixed interval with the next due instant.
type Schedule struct {
	Interval time.Duration `json:"interval"`
	NextRun  time.Time     `json:"next_run,omitempty"`
}

// Due reports whether a run is owed at now: NextRun is zero ("due now") or
// not in the future.
func (s Schedule) Due(now time.Time) bool {
	return s.NextRun.IsZero() || !s.NextRun.After(now)
}

// Next returns the first scheduled instant strictly after now. Missed
// intervals collapse into one next slot instead of replaying a backlog.
func (s Schedule) Next(now time.Time) time.Time {
	return s.After(now).NextRun
}

// After advances the schedule past now.
func (s Schedule) After(now time.Time) Schedule {
	if s.Interval <= 0 {
		return Schedule{Interval: s.Interval}
	}
	next := s.NextRun
	if next.IsZero() {
		next = now
	}
	for !next.After(now) {
		next = next.Add(s.Interval)
	}
	return Schedule{Interval: s.Interval, NextRun: next}
}

// State is the scheduler's persistent memory.
type State struct {
	Schedule   Schedule  `json:"schedule"`
	LastRun    time.Time `json:"last_run,omitempty"`
	LastDigest string    `json:"last_digest,omitempty"`
}

// LoadState reads the state file; a missing file is a fresh state.
func LoadState(path string) (*State, error) {
	if strings.TrimSpace(path) == "" {
		return &State{}, nil
	}
	raw, err := readBounded(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &State{}, nil
		}
		return nil, err
	}
	var st State
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("drift: parse state %s: %w", path, err)
	}
	return &st, nil
}

// SaveState writes the state atomically.
func SaveState(path string, st State) error {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(path, raw, 0o600)
}

// Engine is one scheduled drift check.
type Engine struct {
	Baseline  Baseline
	Scan      func(ctx context.Context) (Surface, error)
	Emit      Emitter
	StatePath string
	Now       func() time.Time
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

// Tick runs the scan when the schedule is due, compares against the baseline,
// emits any alerts and persists the advanced schedule. ran is false when the
// schedule is not due. A failed scan leaves the schedule untouched so the
// next tick retries; a failed emit still persists state so an alert storm
// cannot replay the same alerts forever, but the error is returned.
func (e *Engine) Tick(ctx context.Context) (ran bool, alerts []Alert, err error) {
	if e.Scan == nil {
		return false, nil, errors.New("drift: engine has no scan function")
	}
	now := e.now()
	st, err := LoadState(e.StatePath)
	if err != nil {
		return false, nil, err
	}
	if st.Schedule.Interval <= 0 {
		// Without an interval there is nothing to wait for: refuse instead of
		// running on every tick.
		return false, nil, errors.New("drift: schedule has no interval")
	}
	if !st.Schedule.Due(now) {
		return false, nil, nil
	}
	surface, err := e.Scan(ctx)
	if err != nil {
		return true, nil, fmt.Errorf("drift: scan: %w", err)
	}
	surface = surface.Normalize()
	alerts = Compare(e.Baseline.Surface, surface)

	st.LastRun = now
	st.LastDigest = surface.Digest()
	st.Schedule = st.Schedule.After(now)
	saveErr := SaveState(e.StatePath, *st)

	var emitErr error
	if e.Emit != nil && len(alerts) > 0 {
		emitErr = e.Emit.Emit(ctx, alerts)
	}
	return true, alerts, errors.Join(saveErr, emitErr)
}

func readBounded(path string) ([]byte, error) {
	f, err := os.Open(filepath.Clean(path)) // #nosec G304 -- operator-selected state/baseline path.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, MaxStateBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxStateBytes {
		return nil, fmt.Errorf("drift: %s exceeds %d bytes", path, MaxStateBytes)
	}
	return raw, nil
}

func writeAtomic(path string, raw []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".drift-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
