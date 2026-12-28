package engine

import (
	"math"
	"sync"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/config"
	"github.com/asadbekabdulboqiyev/sift/internal/report"
)

const (
	defaultSearchAccuracy = 0.02
	defaultDecreaseFactor = 0.5
)

// CapacitySearchState converges on the breaking-point concurrency threshold
// using AIMD to discover a safe/broken bracket and binary search to home in
// within the configured relative accuracy.
//
// The state machine is pure logic (no timers, no goroutines) so the
// convergence can be unit-tested deterministically and the same decisions can
// be replayed from recorded stage measurements.
type CapacitySearchState struct {
	Start    int
	MaxUsers int
	Accuracy float64

	// additive is the AIMD additive-increase step (users). Zero defaults to
	// Start (or 1).
	additive int
	// decrease is the AIMD multiplicative-decrease factor (0 < decrease < 1).
	decrease float64

	safe       int // highest known-safe users, 0 = none
	broken     int // lowest known-broken users, 0 = none
	last       int // last probed users
	iterations int
	probing    bool // still searching for an upper bound
	converged  bool
	done       bool
	reason     string

	// Observed inflection telemetry at the tightest known bounds.
	safeRPS       float64
	safeP99MS     float64
	safeErrPct    float64
	brokenRPS     float64
	brokenP99MS   float64
	brokenErrPct  float64
	inflectionRPS float64
	inflectionP99 float64
	inflectionErr float64
}

// NewCapacitySearchState builds a search for [start, MaxUsers] users.
func NewCapacitySearchState(start, maxUsers int, accuracy float64) *CapacitySearchState {
	if start < 1 {
		start = 1
	}
	if maxUsers < start {
		maxUsers = start
	}
	if accuracy <= 0 || accuracy > 1 {
		accuracy = defaultSearchAccuracy
	}
	add := start
	if add < 1 {
		add = 1
	}
	return &CapacitySearchState{
		Start:    start,
		MaxUsers: maxUsers,
		Accuracy: accuracy,
		additive: add,
		decrease: defaultDecreaseFactor,
		probing:  true,
	}
}

// Next returns the next user count to probe. ok is false when the search has
// converged or cannot make progress.
func (s *CapacitySearchState) Next() (users int, ok bool) {
	if s.done {
		return 0, false
	}
	if s.iterations == 0 {
		s.last = clampUsers(s.Start, 1, s.MaxUsers)
		return s.last, true
	}
	if s.converged {
		return 0, false
	}
	if s.broken == 0 {
		// AIMD additive increase: grow linearly until we find a break.
		next := s.last + s.additiveStep()
		if next <= s.last {
			next = s.last + 1
		}
		if s.safe > 0 && next <= s.safe {
			next = s.safe + 1
		}
		if next > s.MaxUsers {
			next = s.MaxUsers
		}
		if next == s.last {
			// Already at cap and still safe.
			s.done = true
			s.converged = true
			s.reason = "no break observed up to max users"
			return 0, false
		}
		s.last = next
		return s.last, true
	}
	// Bracket known: binary search between safe and broken.
	if s.safe == 0 {
		// Broken before any safe point: multiplicative decrease below broken.
		next := int(math.Floor(float64(s.last) * s.decreaseFactor()))
		if next >= s.last {
			next = s.last - 1
		}
		if next < 1 {
			next = 1
		}
		if next == s.last {
			s.done = true
			s.converged = true
			s.reason = "broken at minimum users"
			return 0, false
		}
		s.last = next
		return s.last, true
	}
	if s.relativeGap() <= s.Accuracy || s.broken <= s.safe+1 {
		s.converged = true
		s.done = true
		return 0, false
	}
	mid := s.safe + (s.broken-s.safe)/2
	if mid <= s.safe {
		mid = s.safe + 1
	}
	if mid >= s.broken {
		mid = s.broken - 1
	}
	if mid <= s.safe || mid >= s.broken {
		s.converged = true
		s.done = true
		return 0, false
	}
	s.last = mid
	return s.last, true
}

// Observe records the outcome of probing users. broken indicates the stage
// crossed the configured crash/SLA threshold.
func (s *CapacitySearchState) Observe(users int, broken bool, rps, p99MS, errPct float64) {
	if users < 1 {
		return
	}
	s.iterations++
	if broken {
		if s.broken == 0 || users < s.broken {
			s.broken = users
			s.brokenRPS = rps
			s.brokenP99MS = p99MS
			s.brokenErrPct = errPct
		}
		// AIMD multiplicative decrease signal: once broken is known, Next()
		// switches to binary search (or MD when no safe bound exists).
		s.probing = false
		s.inflectionRPS = s.brokenRPS
		s.inflectionP99 = s.brokenP99MS
		s.inflectionErr = s.brokenErrPct
	} else {
		if users > s.safe {
			s.safe = users
			s.safeRPS = rps
			s.safeP99MS = p99MS
			s.safeErrPct = errPct
		}
	}
	if s.broken > 0 && s.safe > 0 {
		s.probing = false
		if s.relativeGap() <= s.Accuracy || s.broken <= s.safe+1 {
			s.converged = true
			s.done = true
		}
	}
	if s.broken == 0 && s.safe >= s.MaxUsers {
		s.converged = true
		s.done = true
		s.reason = "no break observed up to max users"
	}
}

// Done reports whether the search has finished.
func (s *CapacitySearchState) Done() bool { return s.done }

// Converged reports whether the search reached the accuracy target (or a
// terminal boundary condition).
func (s *CapacitySearchState) Converged() bool { return s.converged }

// Inflection returns the current inflection telemetry. It is meaningful after
// at least one observation.
func (s *CapacitySearchState) Inflection() report.CapacityInflection {
	inf := report.CapacityInflection{
		Mode:               "aimd_binary_search",
		Converged:          s.converged,
		AccuracyTarget:     s.Accuracy,
		Accuracy:           s.relativeGap(),
		Iterations:         s.iterations,
		SafeUsers:          int64(s.safe),
		BrokenUsers:        int64(s.broken),
		InflectionUsers:    int64(s.inflectionUsers()),
		InflectionRPS:      s.inflectionRPS,
		InflectionP99MS:    s.inflectionP99,
		InflectionErrorPct: s.inflectionErr,
		Reason:             s.reason,
	}
	if inf.InflectionRPS == 0 && s.safeRPS > 0 {
		inf.InflectionRPS = s.safeRPS
		inf.InflectionP99MS = s.safeP99MS
		inf.InflectionErrorPct = s.safeErrPct
	}
	// Normalize Inf values for JSON readability.
	if math.IsInf(inf.Accuracy, 1) || math.IsNaN(inf.Accuracy) {
		if s.broken > 0 && s.safe == 0 {
			inf.Accuracy = 1
		} else {
			inf.Accuracy = 0
		}
	}
	return inf
}

func (s *CapacitySearchState) inflectionUsers() int {
	if s.broken > 0 {
		return s.broken
	}
	return s.safe
}

func (s *CapacitySearchState) relativeGap() float64 {
	if s.broken <= 0 || s.safe <= 0 {
		if s.broken > 0 && s.safe == 0 {
			return 1
		}
		return math.Inf(1)
	}
	denom := float64(s.broken)
	if denom <= 0 {
		return math.Inf(1)
	}
	return float64(s.broken-s.safe) / denom
}

func (s *CapacitySearchState) additiveStep() int {
	if s.additive > 0 {
		return s.additive
	}
	if s.Start > 0 {
		return s.Start
	}
	return 1
}

func (s *CapacitySearchState) decreaseFactor() float64 {
	if s.decrease > 0 && s.decrease < 1 {
		return s.decrease
	}
	return defaultDecreaseFactor
}

func clampUsers(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// capacitySearchEnabled reports whether the scenario requests AIMD+binary
// breaking-point convergence.
func capacitySearchEnabled(s *config.Scenario) bool {
	return s != nil && s.Profile.Type == config.ProfileStep && s.Profile.StopOnCrash && s.Profile.CapacitySearch
}

// dynamicStepProfile is a staircase profile whose stages can be appended at
// runtime by the AIMD+binary-search controller. It is safe for concurrent use
// by the controller (writer) and workers (readers).
type dynamicStepProfile struct {
	mu          sync.Mutex
	steps       []int
	stepDur     time.Duration
	maxDur      time.Duration
	maxUsersCap int
}

func (p *dynamicStepProfile) ConcurrencyAt(elapsed time.Duration) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.steps) == 0 {
		return 1
	}
	if p.stepDur <= 0 || elapsed < 0 {
		return p.steps[0]
	}
	i := int(elapsed / p.stepDur)
	if i < 0 {
		i = 0
	}
	if i >= len(p.steps) {
		return p.steps[len(p.steps)-1]
	}
	return p.steps[i]
}

func (p *dynamicStepProfile) MaxConcurrency() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	max := p.maxUsersCap
	for _, u := range p.steps {
		if u > max {
			max = u
		}
	}
	if max < 1 {
		max = 1
	}
	return max
}

func (p *dynamicStepProfile) Duration() time.Duration {
	return p.maxDur
}

func (p *dynamicStepProfile) stepSnapshot() ([]int, time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	cp := make([]int, len(p.steps))
	copy(cp, p.steps)
	return cp, p.stepDur
}

func (p *dynamicStepProfile) appendStage(users int) {
	p.mu.Lock()
	p.steps = append(p.steps, users)
	p.mu.Unlock()
}

func (p *dynamicStepProfile) lastStage() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.steps) == 0 {
		return 0
	}
	return p.steps[len(p.steps)-1]
}

func (e *Engine) configureCapacitySearch() (*dynamicStepProfile, *CapacitySearchState) {
	if !capacitySearchEnabled(e.scenario) {
		return nil, nil
	}
	p := e.scenario.Profile
	start := p.Users
	if len(p.Steps) > 0 {
		start = p.Steps[0]
	}
	if start < 1 {
		start = 10
	}
	maxUsers := 2000
	// Respect an explicit staircase ceiling when provided.
	if len(p.Steps) > 0 {
		peak := 0
		for _, v := range p.Steps {
			if v > peak {
				peak = v
			}
		}
		if peak > maxUsers {
			maxUsers = peak
		}
		// For explicit (non-search) plans keep the ceiling tight.
		if !p.CapacitySearch && peak > 0 {
			maxUsers = peak
		}
	}
	if maxUsers > config.MaxUsers {
		maxUsers = config.MaxUsers
	}
	acc := p.SearchAccuracy
	if acc <= 0 {
		acc = defaultSearchAccuracy
	}
	st := NewCapacitySearchState(start, maxUsers, acc)
	first, ok := st.Next()
	if !ok {
		first = start
	}
	stepDur := time.Duration(p.StepDuration) * time.Second
	if stepDur <= 0 {
		stepDur = 10 * time.Second
	}
	// Safety cap: enough stages for AIMD rise + MD + binary search.
	maxStages := 128
	dp := &dynamicStepProfile{
		steps:       []int{first},
		stepDur:     stepDur,
		maxDur:      time.Duration(maxStages) * stepDur,
		maxUsersCap: maxUsers,
	}
	return dp, st
}

func (e *Engine) wrapCapacitySearchObserver(st *CapacitySearchState, dp *dynamicStepProfile, base func(StageMeasurement) bool) (func(StageMeasurement) bool, func() report.CapacityInflection) {
	var mu sync.Mutex
	var lastInf report.CapacityInflection
	obs := func(m StageMeasurement) bool {
		crash := m.ErrorRatePct > report.CrashErrorPct || (m.P99MS > 0 && m.P99MS > report.CrashP99MS)
		_, stepDur := dp.stepSnapshot()
		secs := stepDur.Seconds()
		rps := 0.0
		if secs > 0 {
			rps = float64(m.Requests) / secs
		}
		mu.Lock()
		st.Observe(m.Users, crash, rps, m.P99MS, m.ErrorRatePct)
		lastInf = st.Inflection()
		next, ok := st.Next()
		mu.Unlock()

		if base != nil {
			base(m) // side effect (prints stage line); search decides continuation
		}
		if !ok {
			return false
		}
		dp.appendStage(next)
		return true
	}
	done := func() report.CapacityInflection {
		mu.Lock()
		defer mu.Unlock()
		inf := st.Inflection()
		if inf.Iterations == 0 && lastInf.Iterations > 0 {
			return lastInf
		}
		return inf
	}
	return obs, done
}
