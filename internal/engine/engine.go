package engine

import (
	"context"
	"crypto/tls"
	"fmt"
	"github.com/asadbekabdulboqiyev/sift/internal/report"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
	"google.golang.org/grpc"

	"github.com/asadbekabdulboqiyev/sift/internal/config"
	"github.com/asadbekabdulboqiyev/sift/internal/fastclient"
	"github.com/asadbekabdulboqiyev/sift/internal/fingerprint"
	sifthttp3 "github.com/asadbekabdulboqiyev/sift/internal/http3"
	"github.com/asadbekabdulboqiyev/sift/internal/httpclient"
	"github.com/asadbekabdulboqiyev/sift/internal/metrics"
	"github.com/asadbekabdulboqiyev/sift/internal/otel"
)

const (
	errTimeout       = "timeout"
	errConnection    = "connection_error"
	errCanceled      = "canceled"
	errOther         = "error"
	errRedirectLimit = "redirect_limit"
	errStatus4xx     = "status_4xx"
	errStatus5xx     = "status_5xx"
	errExtract       = "extract_error"
	errAssert        = "assert_failed"
	bodyReadLimit    = 8 << 20
	defaultUserAgent = "Sift/0.1"
	adjustInterval   = 100 * time.Millisecond
	// dlpSampleEvery is the deterministic modulo schedule for sampled
	// response DLP: one in every N responses is inspected. dlpSampleLimit
	// bounds the inspected prefix to 8KB - the same bound an
	// io.LimitReader(..., 8<<10) would give - so a huge body costs no more
	// than a small one. Both keep the high-RPS pooled hot path untouched:
	// unsampled responses pay a single atomic increment.
	dlpSampleEvery = 100
	dlpSampleLimit = 8 << 10
)

// RunOptions carries per-run output, capture, pool, and sampling configuration.
type RunOptions struct {
	Out      io.Writer
	Quiet    bool
	Capture  ResponseCapture
	Pool     []string
	Progress *ProgressTracker
	// Samples, when non-nil, receives every measurement the engine records
	// (one per executed request attempt) for attestation. See sink.go.
	Samples SampleSink
	// StageObserver, when non-nil and the profile is a staircase, is called
	// once per completed stage with that stage's own measurement. Returning
	// false stops the run early (after the stage has been fully held), which
	// is how a capacity scan avoids hammering a site that already crashed.
	StageObserver func(StageMeasurement) bool
	// ResponseDLP, when non-nil, receives a bounded sample of response bodies
	// on a deterministic modulo schedule (every dlpSampleEvery-th response).
	// The slice is valid only for the duration of the call: it points into the
	// pooled read buffer, so an inspector that needs to keep bytes must copy
	// them (or only keep masked forms). Nil leaves the hot path at one nil
	// check, which is why enabling DLP does not disturb throughput.
	ResponseDLP func(sample []byte)
}

type stepResult struct {
	latency time.Duration
	status  int
	errName string
	// nonce is the target's per-epoch witness code echoed in the response
	// header, empty when the target does not speak the witness protocol.
	nonce string
}

// Worker is the per-virtual-user execution loop used by the engine. The
// engine implements it through loadWorker so a distributed coordinator can
// dispatch users to workers uniformly.
type Worker interface {
	// Run starts the load loop and returns when runCtx is done.
	Run(runCtx, reqBase context.Context, index int)
}

// loadWorker drives a single virtual user through the scenario loop.
type loadWorker struct {
	e *Engine
}

// Run implements the Worker load loop for a single virtual user.
func (w *loadWorker) Run(runCtx, reqBase context.Context, index int) {
	if w.e.gate {
		w.runGatedOnce(runCtx, reqBase, index)
		return
	}
	for {
		if runCtx.Err() != nil {
			return
		}
		if int64(index) >= w.e.target.Load() {
			if err := w.e.signal.wait(runCtx); err != nil {
				return
			}
			continue
		}
		if w.e.limiter != nil {
			if w.e.co {
				// Coordinated-omission mode: measure how far behind its own
				// arrival schedule this request had to wait and credit that
				// skew to the iteration below.
				extra, err := w.e.limiter.acquire(runCtx)
				if err != nil {
					return
				}
				w.e.runIteration(reqBase, index, extra)
				continue
			}
			if err := w.e.limiter.wait(runCtx); err != nil {
				return
			}
		}
		w.e.runIteration(reqBase, index, 0)
	}
}

// Telemetry returns the live telemetry for the current run, or nil if no run
// is in progress. Safe for concurrent reads from the dashboard.
func (e *Engine) Telemetry() *metrics.Telemetry {
	e.teleMu.RLock()
	defer e.teleMu.RUnlock()
	return e.telemetry
}

// CapacityInflection returns the AIMD+binary-search inflection telemetry for
// the last run, or nil when capacity search mode was not used.
func (e *Engine) CapacityInflection() *report.CapacityInflection {
	return e.capacityInflection
}

// runGatedOnce parks the virtual user on the start gate and fires exactly
// one iteration the instant the gate opens — the race-condition primitive:
// N requests hit the target as close to simultaneously as the scheduler
// allows, maximizing the chance of exploiting check-then-act windows.
func (w *loadWorker) runGatedOnce(runCtx, reqBase context.Context, index int) {
	select {
	case <-runCtx.Done():
		return
	case <-w.e.startGate:
	}
	w.e.runIteration(reqBase, index, 0)
}

// Engine executes a configured scenario as a load test and collects its telemetry.
type Engine struct {
	scenario      *config.Scenario
	profile       LoadProfile
	stageObserver func(StageMeasurement) bool
	client        *http.Client
	transport     *http.Transport
	// fast is the stdlib-only HTTP/1.1 fast path used for plaintext GETs
	// when nothing above the socket is customised (see NewWithTransport).
	// It is nil otherwise and every request stays on net/http.
	fast          *fastclient.Transport
	fastExchanges atomic.Int64
	// http3Transport pools QUIC connections for http3 steps. Built with the
	// same dial control as every other socket this engine opens.
	http3Transport http.RoundTripper
	timeout        time.Duration
	keepAlive      bool
	// dialControl is the socket-level authorization hook. It is threaded into
	// every dial the engine opens (HTTP, uTLS, raw TCP/UDP, WebSocket, gRPC and
	// pre-warm) so the decision made before a run is re-applied to the address
	// a socket actually reaches, which closes the DNS-rebind gap.
	dialControl func(network, address string, c syscall.RawConn) error
	limiter     *tokenBucket
	// co enables coordinated-omission correction: when the generator is paced
	// and falls behind its own arrival schedule, the accumulated skew is added
	// to the first request of each iteration so a saturated target is not
	// reported as faster than it really is.
	co bool
	// runMu serializes Run and Close. Run mutates per-run state
	// (stepStats/telemetry/capture/samples/pool/progress/prewarmed)
	// without other locks; a concurrent Close (or a second concurrent
	// Run) raced those fields — including prewarmRing.closeAll niling
	// the slice while get() reads it. Hosts create a fresh engine per
	// run, but library reuse is documented, so the invariant is enforced
	// here rather than by caller discipline.
	runMu     sync.Mutex
	target    atomic.Int64
	signal    *broadcast
	startGate chan struct{}
	gate      bool
	stepStats []*metrics.StepStats
	telemetry *metrics.Telemetry
	teleMu    sync.RWMutex
	targetRPS atomic.Int64
	progress  *ProgressTracker

	// urls caches parsed target URLs (bounded, lock-free lookups) so the hot
	// path does not call url.Parse on every request.
	urls urlCache

	// Pre-warmed connections: round-robin ring of HTTP clients with
	// established TCP+TLS connections, populated before the test starts.
	prewarmed  prewarmRing
	prewarmDur time.Duration

	// Per-virtual-user persistent protocol sessions (guarded by sessMu).
	// Each worker goroutine exclusively touches its own index during the run;
	// the mutex protects the teardown path in closeSessions.
	sessMu   sync.Mutex
	wsConns  map[int]*websocket.Conn
	wsURLs   map[int]string
	tcpConns map[int]net.Conn
	// cookieJars and jarClients are parallel, lock-free slices indexed by
	// virtual user (0..MaxConcurrency-1). They are pre-allocated and fully
	// populated in Run() before any worker starts, so the hot request path is
	// a single slice read with no mutex — the previous global sessMu lock on
	// every request was the throughput bottleneck at 100k+ RPS. The slices
	// are structurally frozen during a run; the lazy fallback (direct library
	// use, or a jar dropped via dropCookieJar) takes sessMu and is never on
	// the hot path. Per-index writes are owned by exactly one worker.
	cookieJars []http.CookieJar
	jarClients []*http.Client
	// grpcConns holds shared ClientConns keyed by target (all workers).
	grpcConns map[string]*grpc.ClientConn

	capture ResponseCapture

	// httpCfg carries the banking transport settings (mTLS certificate,
	// OAuth2 token lifecycle) shared by the main transport, the pre-warm ring
	// and every per-user client. clientRT is the round tripper the clients use
	// (the raw transport, wrapped with OAuth2 when configured).
	httpCfg  httpclient.Config
	clientRT http.RoundTripper

	// samples, when set, receives every attested measurement in real time so a
	// verifiable evidence bundle can be assembled without trusting the
	// reporting layer (see sink.go). Nil disables sampling; the per-request
	// cost is then a single nil check.
	samples SampleSink
	// samplesPtr caches whether samples also implements SampleSinkPtr, so
	// the per-request path pays one interface assertion per run instead of
	// one per request.
	samplesPtr SampleSinkPtr
	sampleSeq  atomic.Uint64

	pool    []string
	poolIdx atomic.Int64

	// responseDLP is this run's sampled response inspector and dlpSeen is the
	// response counter that makes the sampling schedule deterministic. Both
	// are set in Run before any worker starts; nil disables inspection.
	responseDLP func(sample []byte)
	dlpSeen     atomic.Uint64

	// capacityInflection holds the AIMD+binary-search result for the last run.
	capacityInflection *report.CapacityInflection
}

// New builds an Engine without a dial-time authorization hook. It keeps the
// original signature for library callers; security-sensitive callers must use
// NewWithControl.
func New(scenario *config.Scenario) (*Engine, error) {
	return NewWithControl(scenario, nil)
}

// NewWithControl builds an Engine and installs control on every socket it
// opens. The hook runs after the kernel has chosen the remote address but
// before the connection is established, so an authorization decision can
// refuse a DNS-rebound address that differed from the one checked up front.
// A nil control leaves all dial paths at their previous behavior.
func NewWithControl(scenario *config.Scenario, control func(network, address string, c syscall.RawConn) error) (*Engine, error) {
	return NewWithTransport(scenario, control, httpclient.Config{})
}

// NewWithTransport is NewWithControl plus the banking transport settings:
// the mTLS material and OAuth2 token lifecycle are applied to the shared
// transport, the pre-warm ring and every per-user client, so no request path
// silently drops them. Dial guarding (air-gap + circuit breaker) stays on the
// transport's Control hook, which the OAuth2 refresh shares.
func NewWithTransport(scenario *config.Scenario, control func(network, address string, c syscall.RawConn) error, hc httpclient.Config) (*Engine, error) {
	if err := scenario.Normalize(); err != nil {
		return nil, err
	}
	profile, err := buildProfile(scenario.Profile)
	if err != nil {
		return nil, err
	}
	keepAlive := true
	if scenario.Profile.KeepAlive != nil {
		keepAlive = *scenario.Profile.KeepAlive
	}
	maxConns := profile.MaxConcurrency() * 2
	transport := newTransportWithControl(keepAlive, maxConns, fingerprint.Profile(scenario.Profile.TLSFingerprint), control, scenario.Profile.InsecureSkipVerify)
	if err := httpclient.ApplyTransport(transport, hc); err != nil {
		return nil, err
	}
	// The fast path owns nothing above the socket: it is only used when the
	// transport is plain (no proxy), the OAuth2 token lifecycle and the
	// user-agent override are absent, and keep-alive is on. Anything else
	// keeps net/http, so no configured behaviour can be bypassed.
	var fast *fastclient.Transport
	if keepAlive && hc.OAuth2 == nil && hc.UserAgent == "" {
		// https is served only when the transport's own TLS policy can be
		// reused verbatim. A TLS fingerprint is a different ClientHello than
		// crypto/tls produces, so that path stays on net/http; ALPN is pinned
		// to HTTP/1.1 so the fast path never negotiates h2.
		var fastTLS *tls.Config
		if scenario.Profile.TLSFingerprint == "" {
			if transport.TLSClientConfig != nil {
				fastTLS = transport.TLSClientConfig.Clone()
			} else {
				fastTLS = &tls.Config{MinVersion: tls.VersionTLS12}
			}
			fastTLS.NextProtos = []string{"http/1.1"}
		}
		fast = &fastclient.Transport{
			DialContext: (&net.Dialer{
				Timeout:   10 * time.Second,
				KeepAlive: 30 * time.Second,
				Control:   control,
			}).DialContext,
			MaxIdlePerHost:  maxConns,
			MaxConnsPerHost: maxConns,
			TLSConfig:       fastTLS,
		}
	}
	clientRT, err := httpclient.Wrap(transport, hc)
	if err != nil {
		return nil, err
	}
	h3Transport := sifthttp3.LoadTransport(control, scenario.Profile.InsecureSkipVerify)
	// Explicit http2: false (or --no-http2) pins the transport to HTTP/1.1.
	applyHTTP2Preference(transport, scenario.Profile.HTTP2Enabled())

	// For constant-rps mode, the token bucket starts at rate 0 and is
	// dynamically updated by the controller during ramp-up.
	// For other profiles a non-positive RPS means unlimited throughput:
	// no limiter is installed so workers never block on the bucket.
	var limiter *tokenBucket
	if _, ok := profile.(*constantRPSProfile); ok {
		limiter = newTokenBucket(0)
	} else if scenario.Profile.RPS > 0 {
		limiter = newTokenBucket(scenario.Profile.RPS)
	}

	e := &Engine{
		scenario: scenario,
		profile:  profile,
		httpCfg:  hc,
		clientRT: clientRT,
		client: &http.Client{
			Transport:     clientRT,
			Timeout:       time.Duration(scenario.Profile.Timeout) * time.Second,
			CheckRedirect: checkRedirect,
		},
		transport:      transport,
		fast:           fast,
		http3Transport: h3Transport,
		timeout:        time.Duration(scenario.Profile.Timeout) * time.Second,
		keepAlive:      keepAlive,
		dialControl:    control,
		limiter:        limiter,
		co:             scenario.Profile.CoordinatedOmission,
		signal:         newBroadcast(),
		startGate:      make(chan struct{}),
		gate:           scenario.Profile.Gate,
	}
	e.urls.max = maxCachedURLs
	e.stepStats = make([]*metrics.StepStats, len(scenario.Steps))
	for i, step := range scenario.Steps {
		e.stepStats[i] = metrics.NewStepStats(step.Name)
	}
	return e, nil
}

// Run executes the scenario until its profile duration expires or stop_on_status fires.
// Concurrent Run/Close calls are serialized (see runMu): a second Run
// waits for the first to finish, and Close waits for any active Run.
func (e *Engine) Run(ctx context.Context, opts RunOptions) (*metrics.Telemetry, error) {
	e.runMu.Lock()
	defer e.runMu.Unlock()
	out := opts.Out
	if out == nil {
		out = io.Discard
	}

	// Breaking-point search: swap in a dynamic AIMD+binary-search staircase.
	origProfile := e.profile
	searchProfile, searchState := e.configureCapacitySearch()
	if searchProfile != nil {
		e.profile = searchProfile
		defer func() { e.profile = origProfile }()
	}
	e.capacityInflection = nil

	ctx, runSpan := otel.StartSpan(ctx, "engine.run")
	defer runSpan.End()
	runSpan.SetString("engine.target", e.preWarmTargetURL())
	runSpan.SetInt("engine.max_users", int64(e.profile.MaxConcurrency()))
	runSpan.SetInt("engine.duration_s", int64(e.profile.Duration()/time.Second))
	runSpan.SetInt("engine.steps", int64(len(e.scenario.Steps)))
	// Parse static step URLs once, before any worker starts.
	e.prewarmURLs()

	reqBase, reqCancel := context.WithCancel(ctx)
	defer reqCancel()

	runCtx, runCancel := context.WithTimeout(ctx, e.profile.Duration())
	defer runCancel()
	// Fresh run: clear stop_on_status state from any previous run on this
	// Engine instance (library reuse), and release the package-level flag
	// registry entry when this run completes.
	e.stopFlag().reset()
	defer stopFlags.Delete(e)

	// The start gate is per-run state. New() creates one so the field is never
	// nil, but Run closes it, and closing the same channel twice panics — so a
	// second Run on the same Engine (documented library reuse) needs a fresh
	// gate rather than a second close of the previous one.
	if e.gate {
		e.startGate = make(chan struct{})
	}

	e.stageObserver = opts.StageObserver
	if searchState != nil && searchProfile != nil {
		baseObs := e.stageObserver
		obs, done := e.wrapCapacitySearchObserver(searchState, searchProfile, baseObs)
		e.stageObserver = obs
		defer func() {
			inf := done()
			e.capacityInflection = &inf
		}()
	}
	e.capture = opts.Capture
	e.pool = opts.Pool
	e.samples = opts.Samples
	e.samplesPtr = nil
	if ps, ok := opts.Samples.(SampleSinkPtr); ok {
		e.samplesPtr = ps
	}
	e.sampleSeq.Store(0)
	e.responseDLP = opts.ResponseDLP
	e.dlpSeen.Store(0)

	// Per-step statistics are run-scoped. New() created the initial slice for
	// the non-Run callers, but AddStep installs its aggregate pointer only
	// once per StepStats. Reusing those objects would wire every later run's
	// samples to the first run's Telemetry, leaving the current run at zero
	// and contaminating the earlier report. Recreate them with the telemetry.
	e.stepStats = make([]*metrics.StepStats, len(e.scenario.Steps))
	for i, step := range e.scenario.Steps {
		e.stepStats[i] = metrics.NewStepStats(step.Name)
	}

	e.teleMu.Lock()
	e.telemetry = metrics.NewTelemetry()
	e.teleMu.Unlock()
	if e.scenario.Profile.Warmup > 0 {
		e.telemetry.SetWarmup(time.Duration(e.scenario.Profile.Warmup) * time.Second)
	}
	for _, st := range e.stepStats {
		e.telemetry.AddStep(st)
	}

	initialTarget := e.profile.ConcurrencyAt(0)
	e.target.Store(int64(initialTarget))
	e.telemetry.ActiveUsers.Store(int64(initialTarget))

	// Pre-warm TCP+TLS connections before starting workers so the first
	// request from each virtual user skips the handshake penalty.
	if e.scenario.PreWarm {
		connCount := e.scenario.PreWarmConnections
		if connCount <= 0 {
			connCount = e.profile.MaxConcurrency()
		}
		_, _ = fmt.Fprintf(out, "Pre-warming %d connections... ", connCount)
		pwStart := time.Now()
		e.preWarmConnections(connCount)
		e.prewarmDur = time.Since(pwStart)
		_, _ = fmt.Fprintf(out, "done (%s)\n", e.prewarmDur.Round(time.Millisecond))
	}

	if !opts.Quiet {
		e.progress = opts.Progress
		if e.progress == nil {
			e.progress = newProgressTracker(e.profile.Duration(), e.profile.MaxConcurrency(), out)
		}
	}

	// Per-second timeline sampling (used for CSV export and trend analysis).
	samplerDone := make(chan struct{})
	metrics.StartSampling(e.telemetry, &e.telemetry.Timeline, samplerDone)

	var wg sync.WaitGroup
	maxUsers := e.profile.MaxConcurrency()
	// Pre-create per-user cookie jars (and their bound clients) before any
	// worker starts so the hot request path is a lock-free slice read. The
	// extra slot (+1) guards any index that reaches exactly MaxConcurrency.
	e.precreateJars(maxUsers + 1)
	w := &loadWorker{e: e}
	for i := 0; i < maxUsers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			w.Run(runCtx, reqBase, idx)
		}(i)
	}

	if e.gate {
		go func() {
			time.Sleep(150 * time.Millisecond)
			close(e.startGate)
		}()
	} else {
		// Capture telemetry+observer as arguments: the controller
		// goroutine can outlive this Run call, and reading the fields
		// on each tick raced the next Run's reinitialization writes
		// (caught by -race on concurrent-reuse).
		go e.controller(runCtx, e.telemetry, e.stageObserver)
	}

	// Early termination: when stop_on_status fires, close the run window
	// immediately instead of spinning no-op workers for the remaining
	// duration (saves CPU and gives CI an accurate elapsed time). runCancel
	// alone only stops workers at their next loop iteration; reqCancel also
	// reaches iterations already in flight (think_time, retries, in-flight
	// requests) so they cannot issue another request after the global stop.
	// The duration-expiry branch deliberately leaves reqBase alive: normal
	// completion still drains in-flight work until e.timeout.
	go func() {
		select {
		case <-e.stopFlag().notifyChan():
			reqCancel()
			runCancel()
		case <-runCtx.Done():
		}
	}()

	drained := make(chan struct{})
	go func() {
		wg.Wait()
		close(drained)
	}()

	if e.gate {
		<-drained
		runCancel()
	} else {
		<-runCtx.Done()
		runCancel()
		select {
		case <-drained:
		case <-time.After(e.timeout):
			reqCancel()
			<-drained
		}
	}

	if e.progress != nil {
		e.progress.Finish()
	}
	close(samplerDone)
	// Capture the final partial second so short runs are not empty.
	e.telemetry.Timeline.Record(metrics.TimelineSample{
		Second:      int(e.telemetry.Elapsed().Seconds()) + 1,
		Requests:    e.telemetry.TotalRequests(),
		Errors:      e.telemetry.TotalErrors(),
		ActiveUsers: e.telemetry.ActiveUsers.Load(),
		Partial:     true,
	})
	e.closeSessions()
	e.prewarmed.closeAll()
	if c, ok := e.http3Transport.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
	e.telemetry.Finish()
	return e.telemetry, nil
}

func (e *Engine) controller(ctx context.Context, tel *metrics.Telemetry, stageObserver func(StageMeasurement) bool) {
	ticker := time.NewTicker(adjustInterval)
	defer ticker.Stop()
	// Staircase early stop: at each stage boundary measure the stage that just
	// finished and let the observer decide whether the site already broke.
	stair, isStair := e.profile.(staircaseProfile)
	stepSec := 0
	if isStair {
		_, sd := stair.stepSnapshot()
		stepSec = int(sd / time.Second)
	}
	checkedStage := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			elapsed := time.Since(tel.Start)
			if isStair && stageObserver != nil && stepSec > 0 {
				if stageBoundaryStop(stair, stageObserver, tel.Timeline.Snapshot(), &checkedStage) {
					e.stopFlag().mark(fmt.Sprintf("breaking point reached at stage %d", checkedStage))
					return
				}
			}
			target := e.profile.ConcurrencyAt(elapsed)
			if int64(target) != e.target.Load() {
				e.target.Store(int64(target))
				e.signal.notify()
			}
			tel.ActiveUsers.Store(int64(target))
			if int64(target) > tel.PeakUsers.Load() {
				tel.PeakUsers.Store(int64(target))
			}

			// For constant-rps, dynamically adjust the token bucket rate.
			if crps, ok := e.profile.(*constantRPSProfile); ok {
				newRPS := crps.TargetRPSAt(elapsed)
				e.targetRPS.Store(int64(newRPS))
				if e.limiter != nil {
					e.limiter.setRate(newRPS)
				}
			}
		}
	}
}

func (e *Engine) runIteration(reqBase context.Context, userIndex int, coExtra time.Duration) {
	// stop_on_status fired in an earlier iteration → the whole run is halted;
	// every subsequent iteration is a no-op until the run window ends.
	if e.stopFlag().armed() {
		return
	}
	iterCtx, iterSpan := otel.StartSpan(reqBase, "engine.iteration")
	defer iterSpan.End()
	iterSpan.SetInt("user.index", int64(userIndex))

	vars := newVars(e.scenario, userIndex)
	// Released only after the last read of vars below; every use is on this
	// goroutine and nothing retains the map, so this is safe to recycle.
	defer putVars(vars)
	if len(e.pool) > 0 {
		idx := e.poolIdx.Add(1) - 1
		vars["pool"] = e.pool[int(idx%int64(len(e.pool)))]
	}
	iterStart := time.Now()
	record := e.telemetry.Recording()
	// coExtra is handed to the first executed step so the schedule skew shows
	// up in the per-step percentiles (the numbers SLAs are written against),
	// and is also added to the whole-iteration latency below.
	state := &flowState{coExtra: coExtra}
	e.runStepSequence(iterCtx, e.scenario.Steps, vars, userIndex, -1, 0, state)
	if state.stopRun {
		e.stopFlag().mark("stop_on_status fired")
	}
	if record {
		elapsed := time.Since(iterStart) + coExtra
		e.telemetry.Overall.Record(elapsed, state.lastStatus, state.firstErr)
		iterSpan.SetInt("http.status_code", int64(state.lastStatus))
		iterSpan.SetInt("duration_ms", elapsed.Milliseconds())
		if state.firstErr != "" {
			iterSpan.SetString("error", state.firstErr)
		}
	}
	if e.progress != nil {
		e.progress.Update(
			e.telemetry.TotalRequests(),
			e.telemetry.TotalErrors(),
			time.Since(iterStart),
		)
	}
}

func (e *Engine) runStepForUser(ctx context.Context, step config.Step, vars map[string]string, userIndex int) stepResult {
	fullURL := step.URL
	// race_burst dials the same HTTP target as a normal step, so a relative
	// URL resolves against base_url exactly like http/http3. Without this it
	// silently dials "" and every burst attempt fails without a target.
	if (step.Type == "http" || step.Type == "http3" || step.Type == "race_burst") && e.scenario.BaseURL != "" {
		fullURL = strings.TrimRight(e.scenario.BaseURL, "/") + "/" + strings.TrimLeft(step.URL, "/")
	}
	fullURL = render(fullURL, vars)

	ctx, stepSpan := otel.StartSpan(ctx, "engine.step")
	defer stepSpan.End()
	stepSpan.SetString("step.name", step.Name)
	stepSpan.SetString("step.type", step.Type)
	stepSpan.SetString("http.method", step.Method)
	stepSpan.SetString("url", fullURL)

	timeout := e.timeout
	if step.Timeout > 0 {
		timeout = time.Duration(step.Timeout) * time.Second
	}

	var res stepResult
	var body []byte
	switch step.Type {
	case "ws":
		res, body = e.wsClientForUser(userIndex, ctx, fullURL, step, vars, timeout)
	case "grpc":
		if step.GrpcMethod != "" {
			res, body = e.grpcMethodClient(ctx, fullURL, step, vars, timeout)
		} else {
			res, body = e.grpcClient(ctx, fullURL, timeout)
		}
	case "http3":
		res, body = e.http3ClientForUser(userIndex, ctx, fullURL, step, vars, timeout)
	case "tcp", "udp":
		res, body = e.rawClientForUser(userIndex, ctx, step.Type, fullURL, step, vars, timeout)
	case "race_burst":
		res, body = e.raceBurstStep(ctx, fullURL, step, vars, timeout)
	default:
		res, body = e.httpClientForUser(userIndex, ctx, fullURL, step, vars, timeout)
	}
	if res.errName == "" && len(step.Assertions) > 0 {
		if err := checkAssertions(step.Assertions, res.status, body); err != nil {
			res.errName = errAssert
		}
	}
	if e.capture != nil && res.errName != errCanceled {
		e.capture.Record(CapturedResponse{
			Step:   step.Name,
			Method: step.Method,
			URL:    fullURL,
			Status: res.status,
			Err:    res.errName,
			Body:   body,
		})
	}
	stepSpan.SetInt("http.status_code", int64(res.status))
	stepSpan.SetInt("duration_ms", res.latency.Milliseconds())
	if res.errName != "" {
		stepSpan.SetString("error", res.errName)
	}
	return res
}
