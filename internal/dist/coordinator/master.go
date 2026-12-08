package coordinator

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sort"
	"sync"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/config"
	distproto "github.com/asadbekabdulboqiyev/sift/internal/dist/proto"
	"github.com/asadbekabdulboqiyev/sift/internal/report"
)

// Liveness tuning for the fleet monitor. Workers stream a StatusReport
// heartbeat every 2s (see worker.go), so a worker that has sent nothing for
// livenessDeadline is either dead, partitioned, or wedged. The master probes
// it with Ping before declaring it failed.
const (
	livenessCheckInterval = 10 * time.Second
	livenessDeadline      = 30 * time.Second
)

// registerTTL is how long a self-registration stays valid without a
// re-register. Workers re-register every 10s (see cmd/sift-worker),
// so an entry older than this belongs to a dead worker and is pruned so
// auto-discovery never waits on — or selects — a corpse.
var registerTTL = 35 * time.Second

// registerChallengeTTL bounds how long a registration nonce can be replayed.
// It is short: a worker signs and returns the proof within one RPC round trip,
// so a challenge older than this is stale and must be re-requested. Combined
// with one-time consumption, this stops a captured proof from being replayed to
// register the same identity from a different address later.
const registerChallengeTTL = 30 * time.Second

// registerChallenge is the one-time nonce the master issues during the first
// Register call of an attested worker. The worker must sign it (bound to its
// worker_id and address) and retry; the master consumes it on success so no
// nonce can be used twice. Challenges are keyed by (worker_id, address) and
// an unexpired one is re-issued verbatim: a phase-1 call carries no proof, so
// letting it replace the pending nonce would let anyone who can reach
// Register invalidate an honest worker's in-flight proof (registration DoS).
type registerChallenge struct {
	nonce   []byte
	expires time.Time
}

// registerChallengeKey scopes a challenge to one claimant identity at one
// address: the proof is bound to both, so the stored nonce is too.
func registerChallengeKey(workerID, address string) string {
	return workerID + "\x00" + address
}

// MasterConfig configures a distributed coordinator.
type MasterConfig struct {
	Scenario        *config.Scenario
	Workers         []string
	ListenAddr      string
	Token           string
	RunTimeout      time.Duration
	AutoWorkers     int
	RegisterTimeout time.Duration
	// ClientCreds enables TLS when the master dials workers (static fleet).
	// nil keeps plaintext dials.
	ClientCreds credentials.TransportCredentials
	Logf        func(format string, args ...any)
	// AuthorizedWorkers pins worker identities before any telemetry is
	// trusted. Keyed by worker_id, valued by lowercase hex Ed25519 public key.
	// When set and non-empty, self-registration from an unknown worker id (or
	// one whose pinned key does not match) is rejected, so a fleet can only ever
	// accept load from workers it has enrolled. This is the identity half of
	// worker attestation; the signature half for telemetry (RunProgress /
	// RunCompleted) is verified by VerifyProgressSignature and
	// VerifyReportSignature in attest.go, and pinning any key here turns it on.
	AuthorizedWorkers map[string]string
	// RequireWorkerAttestation makes signed telemetry mandatory even when no
	// worker keys are pinned here (SetWorkerKey may pin them later). With it
	// on, a RunProgress or RunCompleted whose Ed25519 signature does not verify
	// against the pinned key of the claimed worker_id is discarded and the
	// worker is marked failed. It is implied by a non-empty AuthorizedWorkers:
	// pinning anyone opts the fleet into attestation.
	RequireWorkerAttestation bool
	// AllowPrivateWorkers permits self-registration from loopback and RFC1918
	// addresses. Default false: an anonymous Register must not make the master
	// dial internal infrastructure or cloud metadata. Static Workers are
	// operator-configured and are never filtered by this flag.
	AllowPrivateWorkers bool
}

// Master is the control plane: it distributes a scenario across workers,
// aggregates live telemetry, tolerates worker loss and merges the final
// reports. It is both a gRPC server (workers register/connect to it) and a gRPC
// client (it commands workers).
type Master struct {
	cfg MasterConfig
	// Embed for gRPC server implementation.
	distproto.UnimplementedMasterWorkerServer

	mu           sync.Mutex
	conns        map[string]*grpc.ClientConn
	clients      map[string]distproto.MasterWorkerClient
	streams      map[string]distproto.MasterWorker_CoordinateClient
	registered   map[string]*distproto.RegisterRequest
	registeredAt map[string]time.Time
	// registerChallenges holds outstanding registration nonces, keyed by
	// (worker_id, address) via registerChallengeKey, for the
	// challenge-response proof of key possession (F-1).
	registerChallenges map[string]*registerChallenge
	// registerLimiter caps Register attempts per remote IP (or worker id for
	// in-process callers). It is a flood brake, not an authentication gate.
	registerLimiter *registerLimiter
	reports         map[string]*report.Report
	finished        map[string]bool
	failed          []string
	// lastSeen tracks the most recent event (progress, heartbeat, status)
	// per connected worker; the liveness loop uses it to spot silent workers.
	lastSeen map[string]time.Time
	// statusReports keeps the latest StatusReport per connected worker so the
	// fleet health (active runs, memory, cpu) is queryable.
	statusReports map[string]*distproto.StatusReport
	// statusLastTS is the newest accepted heartbeat timestamp per worker,
	// the monotonic half of heartbeat anti-replay (see attest.go).
	statusLastTS map[string]int64
	// workerPubs holds the Ed25519 public key pinned for each authorized
	// worker, keyed by worker_id. Populated from MasterConfig.AuthorizedWorkers
	// (fail-closed registration) and by SetWorkerKey (operator rotation).
	workerPubs map[string]ed25519.PublicKey
	// workerIDs binds a connection address to the worker identity that proved
	// ownership of its pinned key, so a stream cannot switch identities
	// mid-run. Keyed by remote address, valued by worker_id.
	workerIDs map[string]string
	// rejected records why a connection was dropped for failing attestation.
	// Keyed by remote address, valued by the human-readable reason.
	rejected map[string]string

	agg            *Aggregator
	runID          string
	runStartedAt   time.Time
	runEndedAt     time.Time
	doneCh         chan struct{}
	doneOnce       sync.Once
	runTimeout     *time.Timer
	workerCount    int
	completed      int
	started        bool
	failureReasons map[string]string
}

// NewMaster builds a Master for the given configuration.
func NewMaster(cfg MasterConfig) *Master {
	logf := cfg.Logf
	if logf == nil {
		logf = log.Printf
	}
	cfg.Logf = logf
	m := &Master{
		cfg:                cfg,
		conns:              make(map[string]*grpc.ClientConn),
		clients:            make(map[string]distproto.MasterWorkerClient),
		streams:            make(map[string]distproto.MasterWorker_CoordinateClient),
		registered:         make(map[string]*distproto.RegisterRequest),
		registeredAt:       make(map[string]time.Time),
		registerChallenges: make(map[string]*registerChallenge),
		registerLimiter:    newRegisterLimiter(),
		reports:            make(map[string]*report.Report),
		finished:           make(map[string]bool),
		lastSeen:           make(map[string]time.Time),
		statusReports:      make(map[string]*distproto.StatusReport),
		workerPubs:         make(map[string]ed25519.PublicKey),
		workerIDs:          make(map[string]string),
		rejected:           make(map[string]string),
		failureReasons:     make(map[string]string),
		agg:                NewAggregator(),
		doneCh:             make(chan struct{}),
	}
	// Seed the pin table from the static config too. Register applies the same
	// map for self-registering workers, but a static fleet never registers, so
	// without this the master would have no key to verify against and would
	// (correctly, but uselessly) reject every signed snapshot.
	for workerID, pubHex := range cfg.AuthorizedWorkers {
		pub, err := attest.ParsePublicKeyHex(pubHex)
		if err != nil {
			// Fail closed: the pin is unusable, so telemetry claiming this id
			// will be rejected until an operator fixes it.
			logf("WARNING: ignoring invalid pinned key for worker %s: %v", workerID, err)
			continue
		}
		m.workerPubs[workerID] = pub
	}
	// A configured allowlist is enough to turn signed telemetry on; the
	// Aggregator gets the same policy so it refuses unverified snapshots as a
	// second line of defence.
	m.syncAttestationModeLocked()
	return m
}

// Aggregator exposes the live fleet telemetry accumulator.
func (m *Master) Aggregator() *Aggregator { return m.agg }

// Done is closed once every worker has reported completion, failed, or the
// run deadline has elapsed.
func (m *Master) Done() <-chan struct{} { return m.doneCh }

// RunID returns the identifier of the current run.
func (m *Master) RunID() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.runID
}

// FailedWorkers lists workers that failed or disconnected during the run.
func (m *Master) FailedWorkers() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, len(m.failed))
	copy(out, m.failed)
	return out
}

// Register implements worker self-registration for auto-discovery. Re-register
// with the same WorkerId replaces the previous entry (worker restart),
// and stale entries (no re-register within registerTTL) are pruned so a dead
// worker can never block or poison auto-discovery.
func (m *Master) Register(ctx context.Context, req *distproto.RegisterRequest) (*distproto.RegisterResponse, error) {
	if req == nil || req.Address == "" {
		return &distproto.RegisterResponse{Accepted: false, Message: "missing worker address"}, nil
	}
	if !m.registerLimiter.allow(registrationSourceKey(ctx, req.WorkerId), time.Now()) {
		return &distproto.RegisterResponse{Accepted: false, Message: "too many registration attempts from this source; retry shortly"}, nil
	}

	m.mu.Lock()
	// Fail closed: with no token, no pinned keys and no attestation
	// requirement, Register would be the one unauthenticated entry point that
	// seeds the dial list. Static --workers fleets never call Register, so
	// closing it costs them nothing. Check this before resolving any supplied
	// hostname so a no-token master cannot be used as a DNS probe either.
	noAuthAnchor := m.cfg.Token == "" && !m.attestationRequiredLocked() && len(m.cfg.AuthorizedWorkers) == 0
	m.mu.Unlock()
	if noAuthAnchor {
		return &distproto.RegisterResponse{Accepted: false, Message: "registration is disabled: configure a control-plane token, pinned worker keys, or --require-attestation"}, nil
	}

	// Validate the address BEFORE storing or dialing it. An authenticated
	// caller must still not be able to plant an address that the master later
	// probes with Ping and sends the scenario to.
	if err := m.addressPolicy().check(ctx, req.Address); err != nil {
		return &distproto.RegisterResponse{Accepted: false, Message: err.Error()}, nil
	}

	m.mu.Lock()
	// Fail closed: when an operator has pinned worker identities, an
	// unlisted worker (or one claiming a listed id with a different key) is
	// rejected before it can stream any telemetry that the aggregator would
	// otherwise trust.
	if len(m.cfg.AuthorizedWorkers) > 0 {
		wantHex, ok := m.cfg.AuthorizedWorkers[req.WorkerId]
		if !ok {
			m.mu.Unlock()
			return &distproto.RegisterResponse{Accepted: false, Message: fmt.Sprintf("worker %q is not pinned by the coordinator", req.WorkerId)}, nil
		}
		pub, err := attest.ParsePublicKeyHex(wantHex)
		if err != nil {
			m.mu.Unlock()
			return &distproto.RegisterResponse{Accepted: false, Message: fmt.Sprintf("worker %q pin is invalid: %v", req.WorkerId, err)}, nil
		}
		m.workerPubs[req.WorkerId] = pub
		m.syncAttestationModeLocked()
	}

	// Proof of key possession (F-1). Knowing an allowlisted worker_id used to
	// be enough to register a fake address and receive the full scenario. When
	// attestation is on, require a challenge-response: call 1 gets a random
	// nonce, call 2 must sign it (bound to worker_id + address) with the key
	// pinned for that id. Verify against the pin directly while holding m.mu —
	// VerifyWorkerSignature would re-take the lock and deadlock here.
	if m.attestationRequiredLocked() {
		pub, pinned := m.workerPubs[req.WorkerId]
		if !pinned {
			m.mu.Unlock()
			return &distproto.RegisterResponse{Accepted: false, Message: fmt.Sprintf("worker %q has no pinned key; attested registration is required", req.WorkerId)}, nil
		}
		challengeKey := registerChallengeKey(req.WorkerId, req.Address)
		if len(req.GetSignature()) == 0 {
			// First phase: issue a one-time nonce. Do not register yet.
			// An unexpired nonce for this (id, address) is re-issued
			// as-is — never replaced — so an unauthenticated phase-1
			// flood cannot invalidate the honest worker's proof.
			if ch, ok := m.registerChallenges[challengeKey]; ok && time.Now().Before(ch.expires) {
				nonce := ch.nonce
				m.mu.Unlock()
				return &distproto.RegisterResponse{Accepted: false, Message: "registration challenge issued", Challenge: nonce}, nil
			}
			nonce := make([]byte, 32)
			if _, err := rand.Read(nonce); err != nil {
				m.mu.Unlock()
				return &distproto.RegisterResponse{Accepted: false, Message: "could not issue registration challenge"}, nil
			}
			m.registerChallenges[challengeKey] = &registerChallenge{nonce: nonce, expires: time.Now().Add(registerChallengeTTL)}
			m.mu.Unlock()
			return &distproto.RegisterResponse{Accepted: false, Message: "registration challenge issued", Challenge: nonce}, nil
		}
		// Second phase: verify the proof against OUR stored nonce (never one
		// supplied by the caller), then consume it so it cannot be replayed.
		ch, ok := m.registerChallenges[challengeKey]
		if !ok || time.Now().After(ch.expires) {
			delete(m.registerChallenges, challengeKey)
			m.mu.Unlock()
			return &distproto.RegisterResponse{Accepted: false, Message: "registration challenge missing or expired; retry"}, nil
		}
		msg := RegistrationAttestationMessage(req.WorkerId, req.Address, ch.nonce)
		if !attest.VerifySig(pub, msg, req.GetSignature()) {
			// Keep the nonce on a bad proof: a bogus/guessed signature from a
			// different source must not invalidate the honest worker's pending
			// challenge. Verification is unforgeable, so allowing another try
			// leaks nothing. Only success consumes the nonce.
			m.mu.Unlock()
			return &distproto.RegisterResponse{Accepted: false, Message: "invalid registration proof"}, nil
		}
		delete(m.registerChallenges, challengeKey)
	}

	m.registered[req.WorkerId] = req
	m.registeredAt[req.WorkerId] = time.Now()
	m.pruneRegisteredLocked()
	n := len(m.registered)
	m.mu.Unlock()
	m.cfg.Logf("worker registered: %s at %s (%d total)", req.WorkerId, req.Address, n)
	return &distproto.RegisterResponse{Accepted: true, Message: "registered"}, nil
}

// SetWorkerKey pins (or rotates) the Ed25519 public key of a worker id. An
// empty hex clears the pin. Callers must hold no lock; it takes the write lock
// itself.
func (m *Master) SetWorkerKey(workerID string, pubHex string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if pubHex == "" {
		delete(m.workerPubs, workerID)
		m.syncAttestationModeLocked()
		return nil
	}
	pub, err := attest.ParsePublicKeyHex(pubHex)
	if err != nil {
		return fmt.Errorf("coordinator: pin worker %s: %w", workerID, err)
	}
	m.workerPubs[workerID] = pub
	m.syncAttestationModeLocked()
	return nil
}

// AuthorizedWorkerPub returns the pinned Ed25519 public key for workerID, if
// one is configured.
func (m *Master) AuthorizedWorkerPub(workerID string) (ed25519.PublicKey, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	pub, ok := m.workerPubs[workerID]
	return pub, ok
}

// VerifyWorkerAttestation checks a worker-signed attestation (Ed25519 over a
// caller-built canonical message) against the public key pinned for workerID.
// It fails closed: an unknown worker, a bad signature, or a key that does not
// match the pinned identity is treated as unauthenticated, so callers must not
// act on telemetry that fails this check.
func (m *Master) VerifyWorkerAttestation(workerID string, pub ed25519.PublicKey, msg, sig []byte) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	pinned, ok := m.workerPubs[workerID]
	if !ok {
		return false
	}
	if subtle.ConstantTimeCompare(pinned, pub) != 1 {
		return false
	}
	return attest.VerifySig(pinned, msg, sig)
}

// pruneRegisteredLocked drops registrations that have not been refreshed
// within registerTTL. Callers must hold m.mu.
func (m *Master) pruneRegisteredLocked() {
	cutoff := time.Now().Add(-registerTTL)
	for id, at := range m.registeredAt {
		if at.Before(cutoff) {
			delete(m.registered, id)
			delete(m.registeredAt, id)
			m.cfg.Logf("dropping stale registration %s (no re-register for %s)", id, registerTTL)
		}
	}
}

// Coordinate implements the master-side stream for workers that connect in.
func (m *Master) Coordinate(stream distproto.MasterWorker_CoordinateServer) error {
	for {
		cmd, err := stream.Recv()
		if err != nil {
			return err
		}
		if _, ok := cmd.Payload.(*distproto.WorkerCommand_GetStatus); ok {
			if err := stream.Send(&distproto.WorkerEvent{
				Payload: &distproto.WorkerEvent_StatusReport{
					StatusReport: &distproto.StatusReport{
						WorkerId: "master",
						Healthy:  true,
					},
				},
			}); err != nil {
				return err
			}
		}
	}
}

// Ping implements the health probe.
func (m *Master) Ping(ctx context.Context, req *distproto.PingRequest) (*distproto.PingResponse, error) {
	return &distproto.PingResponse{Version: Version, WorkerId: "master"}, nil
}

// GetCapabilities advertises the master's capabilities.
func (m *Master) GetCapabilities(ctx context.Context, req *distproto.CapabilitiesRequest) (*distproto.CapabilitiesResponse, error) {
	maxUsers := 0
	if m.cfg.Scenario != nil {
		maxUsers = m.cfg.Scenario.Profile.Users
	}
	return &distproto.CapabilitiesResponse{
		Protocols:        []string{"http", "ws", "grpc", "tcp", "udp"},
		MaxUsers:         int32(maxUsers),
		MaxDurationSec:   7 * 24 * 3600,
		SupportsTls:      true,
		SupportsSessions: true,
	}, nil
}

// RegisteredWorkers returns the addresses of workers that self-registered.
func (m *Master) RegisteredWorkers() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.registered))
	for _, r := range m.registered {
		out = append(out, r.Address)
	}
	sort.Strings(out)
	return out
}

// StatusReports returns the latest status report per connected worker (the
// heartbeat every worker streams over Coordinate). Address-keyed; each report
// carries the worker_id, active run count and system metrics. Used by the
// fleet health monitor and tests.
func (m *Master) StatusReports() map[string]*distproto.StatusReport {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]*distproto.StatusReport, len(m.statusReports))
	for addr, r := range m.statusReports {
		out[addr] = r
	}
	return out
}

// touch records that addr just sent an event; it keeps the liveness loop from
// declaring the worker dead.
func (m *Master) touch(addr string) {
	m.mu.Lock()
	m.lastSeen[addr] = time.Now()
	m.mu.Unlock()
}

// ResolveWorkers returns the static worker list, or waits for AutoWorkers
// registrations when auto-discovery is enabled.
func (m *Master) ResolveWorkers(ctx context.Context) ([]string, error) {
	if len(m.cfg.Workers) > 0 {
		return m.cfg.Workers, nil
	}
	if m.cfg.AutoWorkers <= 0 {
		return nil, errors.New("no workers configured: pass --workers or set --wait-workers")
	}
	timeout := m.cfg.RegisterTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()

	for {
		workers := m.RegisteredWorkers()
		if len(workers) >= m.cfg.AutoWorkers {
			return workers[:m.cfg.AutoWorkers], nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-deadline.C:
			return nil, fmt.Errorf("timed out after %s waiting for %d workers (got %d)", timeout, m.cfg.AutoWorkers, len(workers))
		case <-ticker.C:
		}
	}
}

// isEphemeralPortPressure reports the transient errno values a connect(2)
// returns when a host has no free source port (EADDRNOTAVAIL, and EADDRINUSE
// on stacks that report the same pressure that way). Every other error —
// refused, timeout, DNS failure — is a real result and must surface at once.
func isEphemeralPortPressure(err error) bool {
	return errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.EADDRINUSE)
}

// dialControlFunc is the net.Dialer.Control signature. The hook runs after the
// socket is created but before connect(2), with the RESOLVED peer address, so
// it is the enforcement point for a DNS answer that changed since the policy
// check.
type dialControlFunc = func(network, address string, c syscall.RawConn) error

// Dial tunables. They are variables so the retry loop can be exercised
// deterministically without real sockets or multi-second waits.
var (
	dialRetryBudget    = 4 * time.Second
	dialRetryDelay     = 100 * time.Millisecond
	dialAttemptTimeout = 2 * time.Second
	dialTCP            = func(ctx context.Context, addr string) (net.Conn, error) {
		return (&net.Dialer{Timeout: dialAttemptTimeout}).DialContext(ctx, "tcp", addr)
	}
	// dialTCPWithControl installs the policy hook on the actual socket. A nil
	// control keeps the legacy dialTCP seam (static workers and dial_test.go
	// stubs) unchanged. A non-nil control is passed to net.Dialer.Control, so
	// an address that changed between check() and connect() is re-authorized
	// against the peer the kernel is about to connect to.
	dialTCPWithControl = func(ctx context.Context, addr string, control dialControlFunc) (net.Conn, error) {
		if control == nil {
			return dialTCP(ctx, addr)
		}
		target := addr
		if workerDialTarget != nil {
			resolved, err := workerDialTarget(ctx, addr)
			if err != nil {
				return nil, err
			}
			target = resolved
		}
		return (&net.Dialer{Timeout: dialAttemptTimeout, Control: control}).DialContext(ctx, "tcp", target)
	}
	// workerDialTarget is an injectable dial-target seam used by the rebind
	// regression test to emulate a DNS answer changing after the policy check.
	// It is nil in production: net.Dialer resolves the name itself.
	workerDialTarget func(context.Context, string) (string, error)
)

// dialWorker is the plain dialer used by operator-configured static workers,
// which deliberately bypass the worker-address policy.
func dialWorker(ctx context.Context, addr string) (net.Conn, error) {
	return dialWorkerWithControl(ctx, addr, nil)
}

// dialWorkerWithControl is dialWorker with a socket-level authorization hook.
// A burst of loopback connections (a full test suite, or a master that commands
// many local workers) can temporarily exhaust a host's ephemeral port range;
// while those sockets sit in TIME_WAIT, connect(2) fails with EADDRNOTAVAIL even
// for a healthy listener. Retry only that specific condition, within the
// caller's deadline, instead of declaring a reachable worker dead.
//
// Every retry attempt calls dialTCPWithControl with the same control, so a
// re-resolved (rebound) address is checked on the socket that is actually
// created — never only at policy-check time.
//
// The retry loop is bounded by wall-clock time rather than an attempt count:
// gRPC hands the dialer its own connect context (≈20 s), so a count-based
// bound could stall one connect attempt far past the caller's Ping deadline
// and suppress gRPC's own backoff/failover. Worker addresses are always tcp
// (the worker server listens with net.Listen("tcp")); a custom dialer bypasses
// gRPC's proxy handling, so unix/proxy targets are deliberately not supported.
func dialWorkerWithControl(ctx context.Context, addr string, control dialControlFunc) (net.Conn, error) {
	deadline := time.Now().Add(dialRetryBudget)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	var lastErr error
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			if lastErr == nil {
				lastErr = ctx.Err()
			}
			return nil, lastErr
		}
		attemptTimeout := dialAttemptTimeout
		if remaining < attemptTimeout {
			attemptTimeout = remaining
		}
		attemptCtx, cancel := context.WithTimeout(ctx, attemptTimeout)
		conn, err := dialTCPWithControl(attemptCtx, addr, control)
		cancel()
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if !isEphemeralPortPressure(err) {
			return nil, err
		}
		delay := dialRetryDelay
		if wait := time.Until(deadline); wait < delay {
			delay = wait
		}
		if delay <= 0 {
			return nil, err
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

// Connect dials the workers, verifies each with a Ping and records the healthy
// ones. It errors only when no worker at all is reachable.
func (m *Master) Connect(ctx context.Context, workers []string) ([]string, error) {
	// Static --workers entries are an operator's explicit choice and keep the
	// original dialer. Anything discovered through Register is re-checked at
	// connect time in case DNS changed or a re-registration raced resolution.
	static := make(map[string]bool, len(m.cfg.Workers))
	for _, addr := range m.cfg.Workers {
		static[addr] = true
	}
	var healthy []string
	for _, addr := range workers {
		creds := insecure.NewCredentials()
		if m.cfg.ClientCreds != nil {
			creds = m.cfg.ClientCreds
		}
		dialer := m.gatedDialWorker
		if static[addr] {
			dialer = dialWorker
		}
		conn, err := grpc.NewClient(addr, append([]grpc.DialOption{
			grpc.WithTransportCredentials(creds),
			grpc.WithContextDialer(dialer),
		}, ClientOptions(m.cfg.Token)...)...)
		if err != nil {
			m.cfg.Logf("worker %s dial failed: %v", addr, err)
			continue
		}
		client := distproto.NewMasterWorkerClient(conn)
		pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_, err = client.Ping(pingCtx, &distproto.PingRequest{})
		cancel()
		if err != nil {
			m.cfg.Logf("worker %s ping failed: %v", addr, err)
			_ = conn.Close()
			continue
		}
		m.mu.Lock()
		m.conns[addr] = conn
		m.clients[addr] = client
		m.lastSeen[addr] = time.Now()
		m.mu.Unlock()
		healthy = append(healthy, addr)
		m.cfg.Logf("connected to worker: %s", addr)
	}
	if len(healthy) == 0 {
		return nil, errors.New("no reachable workers")
	}
	return healthy, nil
}

// StartRun opens a stream to every connected worker and dispatches the
// per-worker slice of the scenario.
func (m *Master) StartRun(ctx context.Context, runID string) error {
	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return errors.New("run already started")
	}
	// Deterministic order keeps worker_index stable.
	addrs := make([]string, 0, len(m.clients))
	for addr := range m.clients {
		addrs = append(addrs, addr)
	}
	sort.Strings(addrs)
	m.runID = runID
	m.runStartedAt = time.Now()
	m.workerCount = len(addrs)
	if len(addrs) == 0 {
		m.mu.Unlock()
		return errors.New("no connected workers")
	}
	// Commit "started" only after validation passes: a rejected start must
	// remain retryable instead of reporting "run already started" forever.
	m.started = true
	m.mu.Unlock()

	// rollback unwinds a partially dispatched start: workers that already
	// received StartRun are told to stop (their engines start immediately
	// on receipt), streams are closed, and the started latch is released
	// so the caller can retry instead of being locked out forever while
	// engines it can no longer observe keep running.
	rollback := func(err error) error {
		m.StopRun(runID, true)
		m.mu.Lock()
		streams := m.streams
		m.streams = make(map[string]distproto.MasterWorker_CoordinateClient, len(streams))
		m.started = false
		m.runID = ""
		m.runStartedAt = time.Time{}
		m.workerCount = 0
		m.mu.Unlock()
		for _, st := range streams {
			_ = st.CloseSend()
		}
		return err
	}

	total := m.workerCount
	for i, addr := range addrs {
		m.mu.Lock()
		client := m.clients[addr]
		m.mu.Unlock()

		stream, err := client.Coordinate(ctx)
		if err != nil {
			return rollback(fmt.Errorf("worker %s stream: %w", addr, err))
		}
		m.mu.Lock()
		m.streams[addr] = stream
		m.mu.Unlock()

		workerScenario := SplitScenario(m.cfg.Scenario, i, total)
		if err := stream.Send(&distproto.WorkerCommand{
			Payload: &distproto.WorkerCommand_StartRun{
				StartRun: &distproto.StartRun{
					RunId:        runID,
					Scenario:     ScenarioToProto(workerScenario),
					WorkerIndex:  int32(i),
					TotalWorkers: int32(total), // #nosec G115 -- configuration/protocol values are within expected int32 range
					MasterAddr:   m.cfg.ListenAddr,
				},
			},
		}); err != nil {
			return rollback(fmt.Errorf("worker %s start: %w", addr, err))
		}
		m.cfg.Logf("started run %s on worker %s (%d users)", runID, addr, workerScenario.Profile.Users)
	}

	for _, addr := range addrs {
		m.mu.Lock()
		stream := m.streams[addr]
		m.mu.Unlock()
		go m.recvLoop(addr, stream)
	}
	go m.livenessLoop(addrs)

	if m.cfg.RunTimeout > 0 {
		m.mu.Lock()
		m.runTimeout = time.AfterFunc(m.cfg.RunTimeout, func() {
			m.cfg.Logf("run deadline %s exceeded; requesting graceful stop to collect actual partial timing", m.cfg.RunTimeout)
			m.StopRun(runID, true)
			// Allow workers to finish in-flight work and send RunCompleted reports
			// with actual measured timing before finalizing partial results.
			go func() {
				grace := 10 * time.Second
				if m.cfg.RunTimeout > 0 && m.cfg.RunTimeout < grace {
					grace = m.cfg.RunTimeout / 2
					if grace < 2*time.Second {
						grace = 2 * time.Second
					}
				}
				select {
				case <-m.doneCh:
					return
				case <-time.After(grace):
					m.forceDone()
				}
			}()
		})
		m.mu.Unlock()
	}
	return nil
}

func (m *Master) recvLoop(addr string, stream distproto.MasterWorker_CoordinateClient) {
	for {
		event, err := stream.Recv()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				m.cfg.Logf("worker %s stream closed: %v", addr, err)
				m.mu.Lock()
				if m.failureReasons[addr] == "" {
					m.failureReasons[addr] = err.Error()
				}
				m.mu.Unlock()
			} else {
				m.mu.Lock()
				if m.failureReasons[addr] == "" {
					m.failureReasons[addr] = "stream closed"
				}
				m.mu.Unlock()
			}
			m.workerFinished(addr, true)
			return
		}
		switch p := event.Payload.(type) {
		case *distproto.WorkerEvent_RunProgress:
			// Verification happens before the snapshot can reach the
			// Aggregator; a rejected payload ends the connection.
			if !m.handleRunProgress(addr, p.RunProgress, stream) {
				return
			}
			m.touch(addr)
		case *distproto.WorkerEvent_RunCompleted:
			if !m.handleRunCompleted(addr, p.RunCompleted, stream) {
				return
			}
			m.cfg.Logf("worker %s completed run", addr)
			if p.RunCompleted != nil {
				m.storeReport(addr, p.RunCompleted.Report)
			}
			m.touch(addr)
			m.workerFinished(addr, false)
			return
		case *distproto.WorkerEvent_RunFailed:
			// Fail-closed like progress/final-report: in an attested fleet an
			// unsigned or replayed failure must not be able to end the run.
			if !m.handleRunFailed(addr, p.RunFailed, stream) {
				return
			}
			msg := ""
			if p.RunFailed != nil {
				msg = p.RunFailed.Error
			}
			m.cfg.Logf("worker %s run failed: %s", addr, msg)
			if msg != "" {
				m.mu.Lock()
				m.failureReasons[addr] = msg
				m.mu.Unlock()
			}
			m.touch(addr)
			m.workerFinished(addr, true)
			return
		case *distproto.WorkerEvent_RunStarted:
			m.cfg.Logf("worker %s run started", addr)
			m.touch(addr)
		case *distproto.WorkerEvent_StatusReport:
			if p.StatusReport != nil {
				// Same fail-closed posture as progress/final-report: verify the
				// heartbeat signature before keeping it for the fleet monitor.
				if !m.handleStatusReport(addr, p.StatusReport, stream) {
					return
				}
				m.storeStatus(addr, p.StatusReport)
			}
			m.touch(addr)
		}
	}
}

// storeStatus keeps the worker's latest heartbeat for the fleet monitor.
func (m *Master) storeStatus(addr string, sr *distproto.StatusReport) {
	if sr == nil {
		return
	}
	m.mu.Lock()
	m.statusReports[addr] = sr
	m.mu.Unlock()
}

func (m *Master) storeReport(addr string, protoReport *distproto.Report) {
	rep := ReportFromProto(protoReport)
	if rep == nil {
		return
	}
	m.mu.Lock()
	m.reports[addr] = rep
	m.mu.Unlock()
}

// partialReportLocked synthesizes a best-effort partial final report from the
// latest per-worker telemetry snapshot. It must be called with m.mu held and
// never fabricates planned/profile duration or fake metrics. If no telemetry
// snapshot exists, it may return a minimal failure-evidence report only when
// a failure reason is known (RunFailed/disconnect/liveness/timeout paths)
// so unmeasured workers are preserved without fabricating metrics.
func (m *Master) partialReportLocked(addr string) *report.Report {
	reason := m.failureReasons[addr]
	lastSeen := m.lastSeen[addr]
	end := lastSeen
	if end.IsZero() {
		end = m.runEndedAt
	}
	if end.IsZero() {
		end = time.Now()
	}
	start := m.runStartedAt

	if snap, ok := m.agg.SnapshotOf(addr); ok && snap != nil {
		return partialReportFromSnapshot(m.cfg.Scenario, snap, start, end, reason)
	}
	if reason == "" {
		return nil
	}
	return noSnapshotFailureReport(m.cfg.Scenario, start, end, reason)
}

func noSnapshotFailureReport(sc *config.Scenario, runStart, end time.Time, reason string) *report.Report {
	errs := map[string]uint64{
		"distributed:partial_worker": 1,
		"distributed:no_snapshot":    1,
	}

	rep := &report.Report{
		Status:        make(map[int]uint64),
		Errors:        errs,
		StartedAt:     time.Time{},
		EndedAt:       time.Time{},
		Duration:      0,
		TotalRequests: 0,
		TotalErrors:   0,
		RPS:           0,
		Overall: report.StepReport{
			Name:       "overall",
			Requests:   0,
			Errors:     0,
			Status:     make(map[int]uint64),
			ErrorTypes: copyErrorMap(errs),
		},
	}
	if sc != nil {
		rep.Name = sc.Name
		if sc.BaseURL != "" {
			rep.BaseURL = sc.BaseURL
		} else if len(sc.Steps) > 0 {
			rep.BaseURL = sc.Steps[0].URL
		}
		rep.LoadProfile = sc.Profile.Type
		rep.TargetRPS = sc.Profile.TargetRPS
	}
	// Preserve observation bounds only when defensible and consistent; do not
	// derive a measured duration from them.
	if !runStart.IsZero() && !end.IsZero() && !end.Before(runStart) {
		rep.StartedAt = runStart
		rep.EndedAt = end
	}
	_ = reason
	return rep
}

func partialReportFromSnapshot(sc *config.Scenario, snap *distproto.TelemetrySnapshot, runStart, end time.Time, reason string) *report.Report {
	if snap == nil {
		return nil
	}
	duration := time.Duration(snap.ElapsedMs) * time.Millisecond
	if duration < 0 {
		duration = 0
	}
	if end.IsZero() {
		if snap.Timestamp > 0 {
			end = time.UnixMilli(snap.Timestamp)
		} else {
			end = time.Now()
		}
	}
	start := time.Time{}
	if duration > 0 {
		start = end.Add(-duration)
	} else if !runStart.IsZero() && !end.Before(runStart) {
		// No defensible measured elapsed; do not fabricate duration from bounds.
		start = runStart
	}

	status := StatusFromProto(snap.StatusCodes)
	if status == nil {
		status = make(map[int]uint64)
	}
	errs := ErrorsFromProto(snap.ErrorTypes)
	if errs == nil {
		errs = make(map[string]uint64)
	}
	errs["distributed:partial_worker"]++
	if reason != "" {
		// Keep a bounded marker without inventing metric counts; counts remain snapshot-derived.
		_ = reason
	}

	rep := &report.Report{
		Status:        status,
		Errors:        errs,
		StartedAt:     start,
		EndedAt:       end,
		Duration:      duration,
		ActiveUsers:   snap.ActiveUsers,
		TotalRequests: uint64(snap.TotalRequests), // #nosec G115 -- counters are expected to remain within int64 range
		TotalErrors:   uint64(snap.TotalErrors),   // #nosec G115 -- counters are expected to remain within int64 range
		RPS:           snap.Rps,
	}
	if sc != nil {
		rep.Name = sc.Name
		if sc.BaseURL != "" {
			rep.BaseURL = sc.BaseURL
		} else if len(sc.Steps) > 0 {
			rep.BaseURL = sc.Steps[0].URL
		}
		rep.LoadProfile = sc.Profile.Type
		rep.TargetRPS = sc.Profile.TargetRPS
	}
	if rep.TotalRequests > 0 {
		rep.ErrorRatePct = float64(rep.TotalErrors) / float64(rep.TotalRequests) * 100
	}
	if rep.Duration > 0 && rep.RPS <= 0 {
		rep.RPS = float64(rep.TotalRequests) / rep.Duration.Seconds()
	}

	if lat := snap.Latency; lat != nil {
		min, avg, max, p50, p95, p99 := latencyFromProto(lat)
		rep.Overall = report.StepReport{
			Name:       "overall",
			Requests:   rep.TotalRequests,
			Errors:     rep.TotalErrors,
			Status:     copyStatusMap(status),
			ErrorTypes: copyErrorMap(errs),
			Min:        min,
			Avg:        avg,
			Max:        max,
			P50:        p50,
			P95:        p95,
			P99:        p99,
		}
	} else {
		rep.Overall = report.StepReport{
			Name:       "overall",
			Requests:   rep.TotalRequests,
			Errors:     rep.TotalErrors,
			Status:     copyStatusMap(status),
			ErrorTypes: copyErrorMap(errs),
		}
	}

	for _, st := range snap.Steps {
		if st == nil {
			continue
		}
		min, avg, max, p50, p95, p99 := latencyFromProto(st.Latency)
		sr := report.StepReport{
			Name:       st.Name,
			Requests:   uint64(st.Requests), // #nosec G115 -- counters are expected to remain within int64 range
			Errors:     uint64(st.Errors),   // #nosec G115 -- counters are expected to remain within int64 range
			Status:     StatusFromProto(st.StatusCodes),
			ErrorTypes: ErrorsFromProto(st.ErrorTypes),
			Min:        min,
			Avg:        avg,
			Max:        max,
			P50:        p50,
			P95:        p95,
			P99:        p99,
		}
		if sr.Status == nil {
			sr.Status = make(map[int]uint64)
		}
		if sr.ErrorTypes == nil {
			sr.ErrorTypes = make(map[string]uint64)
		}
		rep.Steps = append(rep.Steps, sr)
	}

	// Normalize timing for consistency without inventing planned duration.
	switch {
	case rep.Duration > 0 && !rep.StartedAt.IsZero():
		rep.EndedAt = rep.StartedAt.Add(rep.Duration)
	case rep.Duration > 0 && !rep.EndedAt.IsZero():
		rep.StartedAt = rep.EndedAt.Add(-rep.Duration)
	case rep.Duration <= 0:
		// No defensible measured duration; keep bounds only if both known, else leave unset.
		if rep.StartedAt.IsZero() || rep.EndedAt.IsZero() || rep.EndedAt.Before(rep.StartedAt) {
			rep.StartedAt = time.Time{}
			rep.EndedAt = time.Time{}
			rep.Duration = 0
		} else {
			rep.Duration = 0
		}
	}
	return rep
}

func copyStatusMap(in map[int]uint64) map[int]uint64 {
	out := make(map[int]uint64, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func copyErrorMap(in map[string]uint64) map[string]uint64 {
	out := make(map[string]uint64, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func (m *Master) workerFinished(addr string, failed bool) {
	m.mu.Lock()
	if m.finished[addr] {
		m.mu.Unlock()
		return
	}
	m.finished[addr] = true
	m.completed++
	// Preserve partial evidence before dropping live telemetry. Do not fabricate:
	// synthesize only when a final report is missing and a defensible snapshot exists.
	if failed && m.reports[addr] == nil {
		if rep := m.partialReportLocked(addr); rep != nil {
			m.reports[addr] = rep
		}
	}
	if failed {
		m.failed = append(m.failed, addr)
		m.agg.Forget(addr)
	}
	done := m.completed >= m.workerCount
	m.mu.Unlock()
	if done {
		m.finish()
	}
}

func (m *Master) finish() {
	m.mu.Lock()
	if m.runEndedAt.IsZero() {
		m.runEndedAt = time.Now()
	}
	if m.runTimeout != nil {
		m.runTimeout.Stop()
	}
	// Defensive: if called with stragglers, preserve any available partial timing.
	if m.completed < m.workerCount {
		for addr := range m.clients {
			if m.finished[addr] || m.reports[addr] != nil {
				continue
			}
			if rep := m.partialReportLocked(addr); rep != nil {
				m.reports[addr] = rep
			}
		}
	}
	m.mu.Unlock()
	m.doneOnce.Do(func() { close(m.doneCh) })
}

func (m *Master) forceDone() {
	m.mu.Lock()
	if m.runEndedAt.IsZero() {
		m.runEndedAt = time.Now()
	}
	// Synthesize partial reports for workers that never sent a final report.
	// Preserve telemetry-backed partials when available; otherwise preserve a
	// minimal no-snapshot failure-evidence report (no fabricated metrics).
	addrs := make([]string, 0, len(m.clients))
	for addr := range m.clients {
		addrs = append(addrs, addr)
	}
	for _, addr := range addrs {
		if m.finished[addr] || m.reports[addr] != nil {
			continue
		}
		if m.failureReasons[addr] == "" {
			m.failureReasons[addr] = "run ended before worker reported completion"
		}
		if rep := m.partialReportLocked(addr); rep != nil {
			m.reports[addr] = rep
		}
		m.finished[addr] = true
		m.completed++
		m.failed = append(m.failed, addr)
		m.agg.Forget(addr)
	}
	if m.runTimeout != nil {
		m.runTimeout.Stop()
	}
	m.mu.Unlock()
	m.doneOnce.Do(func() { close(m.doneCh) })
}

// livenessLoop runs for the duration of a run and watches for workers that
// stopped sending events (progress or heartbeats). Combined with a direct
// Ping probe this catches workers that are dead, partitioned or wedged with a
// still-open stream — which stream-close detection alone would miss.
func (m *Master) livenessLoop(addrs []string) {
	ticker := time.NewTicker(livenessCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-m.doneCh:
			return
		case <-ticker.C:
			m.checkLiveness(addrs)
		}
	}
}

func (m *Master) checkLiveness(addrs []string) {
	var stale []string
	now := time.Now()
	m.mu.Lock()
	for _, addr := range addrs {
		if m.finished[addr] {
			continue
		}
		last, ok := m.lastSeen[addr]
		if !ok || now.Sub(last) > livenessDeadline {
			stale = append(stale, addr)
		}
	}
	m.mu.Unlock()

	for _, addr := range stale {
		if m.probeWorker(addr) {
			// Alive, just quiet (e.g. a worker between runs). Reset the clock.
			m.cfg.Logf("worker %s was silent >%s but Ping succeeded; keeping it", addr, livenessDeadline)
			m.mu.Lock()
			m.lastSeen[addr] = time.Now()
			m.mu.Unlock()
			continue
		}
		m.cfg.Logf("worker %s DEAD: no heartbeat for %s and Ping failed", addr, livenessDeadline)
		m.mu.Lock()
		if m.failureReasons[addr] == "" {
			m.failureReasons[addr] = "liveness timeout"
		}
		if s, ok := m.streams[addr]; ok {
			// Closing the send side unblocks recvLoop, which then marks the
			// worker finished through the normal path (idempotent).
			_ = s.CloseSend()
		}
		m.mu.Unlock()
		m.workerFinished(addr, true)
	}
}

// probeWorker asks a worker for its Ping response with a bounded deadline.
// A nil client (never connected) counts as unreachable.
func (m *Master) probeWorker(addr string) bool {
	m.mu.Lock()
	client := m.clients[addr]
	m.mu.Unlock()
	if client == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := client.Ping(ctx, &distproto.PingRequest{})
	return err == nil
}

// PartialReportForTest exposes synthesized partial report logic for tests.
func (m *Master) PartialReportForTest(addr string) *report.Report {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.partialReportLocked(addr)
}

// StopRun asks the workers to stop the run.
func (m *Master) StopRun(runID string, graceful bool) {
	m.mu.Lock()
	streams := make(map[string]distproto.MasterWorker_CoordinateClient, len(m.streams))
	for addr, s := range m.streams {
		streams[addr] = s
	}
	m.mu.Unlock()
	for addr, stream := range streams {
		if err := stream.Send(&distproto.WorkerCommand{
			Payload: &distproto.WorkerCommand_StopRun{
				StopRun: &distproto.StopRun{RunId: runID, Graceful: graceful},
			},
		}); err != nil {
			m.cfg.Logf("stop command to %s failed: %v", addr, err)
		}
	}
}

// FinalReport merges the reports received so far. It may be called before Done
// to inspect partial results.
func (m *Master) FinalReport() *report.Report {
	m.mu.Lock()
	list := make([]*report.Report, 0, len(m.reports))
	order := make([]string, 0, len(m.reports))
	for addr := range m.reports {
		order = append(order, addr)
	}
	sort.Strings(order)
	for _, addr := range order {
		list = append(list, m.reports[addr])
	}
	scenario := m.cfg.Scenario
	m.mu.Unlock()
	return MergeReports(scenario, list)
}

// Close releases all worker connections.
func (m *Master) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, conn := range m.conns {
		_ = conn.Close()
	}
	m.conns = make(map[string]*grpc.ClientConn)
	m.clients = make(map[string]distproto.MasterWorkerClient)
}
