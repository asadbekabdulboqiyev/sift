package support

// watchdog.go - the deterministic restart policy.
//
// The Supervisor is a pure state machine: the CLI feeds it liveness and
// heartbeat readings, it decides healthy / wait / restart / give-up. It owns
// no goroutine, so a crash-restart cycle is a table test, not a sleep.

import (
	"fmt"
	"sync"
	"time"
)

// RecoveryEvent is one structured watchdog decision.
type RecoveryEvent struct {
	At        time.Time `json:"at"`
	Process   string    `json:"process"`
	Action    string    `json:"action"` // healthy, wait, restart, flush-failed, give-up
	Reason    string    `json:"reason"`
	Restarts  int       `json:"restarts"`
	BackoffMS int64     `json:"backoff_ms,omitempty"`
}

// Policy bounds the restarts.
type Policy struct {
	MinBackoff       time.Duration
	MaxBackoff       time.Duration
	MaxRestarts      int
	HeartbeatTimeout time.Duration
}

// DefaultPolicy is 1s doubling to 1m, five restarts, a 15s heartbeat window.
func DefaultPolicy() Policy {
	return Policy{MinBackoff: time.Second, MaxBackoff: time.Minute, MaxRestarts: 5, HeartbeatTimeout: 15 * time.Second}
}

// FlushHook runs before a restart. The CLI flushes the XDP blocklist state and
// the audit trail here; an error cancels the restart (never lose evidence).
type FlushHook func(process string) error

type procState struct {
	restarts     int
	nextAttempt  time.Time
	healthySince time.Time
}

// Supervisor is the restart policy, safe for concurrent use.
type Supervisor struct {
	mu     sync.Mutex
	policy Policy
	now    func() time.Time
	procs  map[string]*procState
	events []RecoveryEvent
	flush  FlushHook
}

// NewSupervisor builds a supervisor with a clock (tests pin it).
func NewSupervisor(p Policy, now func() time.Time) *Supervisor {
	if p.MinBackoff <= 0 {
		p.MinBackoff = time.Second
	}
	if p.MaxBackoff < p.MinBackoff {
		p.MaxBackoff = p.MinBackoff
	}
	if p.MaxRestarts <= 0 {
		p.MaxRestarts = 5
	}
	if p.HeartbeatTimeout <= 0 {
		p.HeartbeatTimeout = 15 * time.Second
	}
	if now == nil {
		now = time.Now
	}
	return &Supervisor{policy: p, now: now, procs: map[string]*procState{}}
}

// SetFlushHook installs the pre-restart flush.
func (s *Supervisor) SetFlushHook(h FlushHook) {
	s.mu.Lock()
	s.flush = h
	s.mu.Unlock()
}

// Policy returns the active policy.
func (s *Supervisor) Policy() Policy { return s.policy }

// Backoff is the delay before restart n (0-based): min << n, capped at max.
func (s *Supervisor) Backoff(n int) time.Duration {
	d := s.policy.MinBackoff
	for i := 0; i < n && d < s.policy.MaxBackoff; i++ {
		d *= 2
	}
	if d > s.policy.MaxBackoff {
		d = s.policy.MaxBackoff
	}
	return d
}

// Observe records one reading and decides what to do. A fresh heartbeat of a
// running process resets the backoff; a dead or silent one schedules a restart.
func (s *Supervisor) Observe(name string, running bool, heartbeat time.Time) RecoveryEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	st := s.procs[name]
	if st == nil {
		st = &procState{}
		s.procs[name] = st
	}
	ev := RecoveryEvent{At: now, Process: name, Restarts: st.restarts}
	if running && !heartbeat.IsZero() && now.Sub(heartbeat) <= s.policy.HeartbeatTimeout {
		// The backoff is reset only after sustained health: a process that is
		// alive for one tick after every restart must not reset its budget.
		if st.healthySince.IsZero() {
			st.healthySince = now
		}
		if now.Sub(st.healthySince) >= s.policy.HeartbeatTimeout {
			st.restarts = 0
			st.nextAttempt = time.Time{}
		}
		ev.Action, ev.Reason = "healthy", "heartbeat is fresh"
		return ev
	}
	st.healthySince = time.Time{}
	if running {
		ev.Reason = fmt.Sprintf("heartbeat is %s old (timeout %s)", now.Sub(heartbeat).Round(time.Millisecond), s.policy.HeartbeatTimeout)
	} else {
		ev.Reason = "process is not running"
	}
	if st.restarts >= s.policy.MaxRestarts {
		ev.Action = "give-up"
		s.events = append(s.events, ev)
		return ev
	}
	if now.Before(st.nextAttempt) {
		ev.Action = "wait"
		ev.BackoffMS = st.nextAttempt.Sub(now).Milliseconds()
		return ev // waiting is not an event worth spamming
	}
	if s.flush != nil {
		if err := s.flush(name); err != nil {
			ev.Action = "flush-failed"
			ev.Reason += "; flush: " + err.Error()
			s.events = append(s.events, ev)
			return ev
		}
	}
	backoff := s.Backoff(st.restarts)
	st.restarts++
	st.nextAttempt = now.Add(backoff)
	ev.Action, ev.Restarts, ev.BackoffMS = "restart", st.restarts, backoff.Milliseconds()
	s.events = append(s.events, ev)
	return ev
}

// Restarts is the current restart count for one process.
func (s *Supervisor) Restarts(name string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st := s.procs[name]; st != nil {
		return st.restarts
	}
	return 0
}

// Events returns the recorded recovery history (a copy).
func (s *Supervisor) Events() []RecoveryEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]RecoveryEvent(nil), s.events...)
}
