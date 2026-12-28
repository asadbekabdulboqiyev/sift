package config

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/asadbekabdulboqiyev/sift/internal/fingerprint"
)

// ProfileSteady and the sibling constants below name the load profiles
// accepted by Profile.Normalize.
const (
	ProfileSteady      = "steady"
	ProfileSoak        = "soak"
	ProfileLinearRamp  = "linear-ramp"
	ProfileSpike       = "spike"
	ProfileWave        = "wave"
	ProfileConstantRPS = "constant-rps"
	ProfileBurst       = "burst"
	// ProfileStep is a staircase: the user count climbs through Steps, each
	// held for StepDuration seconds, so the breaking point can be observed
	// instead of extrapolated from a single operating point.
	ProfileStep = "step"

	// Default caps (safety for open-core/public APIs). AEGIS-CORE enterprise
	// binary may lift these via DisableLimits().
	DefaultMaxUsers           = 100_000
	DefaultMaxRPS             = 1_000_000
	DefaultMaxDurationSeconds = 7 * 24 * 60 * 60 // 7 days
	// MaxTimeoutSeconds caps per-request/per-step timeouts accepted by Normalize and public APIs.
	MaxTimeoutSeconds = 5 * 60 // 5 minutes

	// maxScenarioFileBytes caps how much of a scenario file Load will read into
	// memory. One extra byte is read so an oversized file can be detected and
	// reported without ever materializing the whole file.
	maxScenarioFileBytes = 8 << 20 // 8 MiB
)

var (
	// MaxUsers caps virtual users accepted by Normalize and public APIs.
	MaxUsers = DefaultMaxUsers
	// MaxRPS caps RPS/target-rps values accepted by Normalize and public APIs.
	MaxRPS = DefaultMaxRPS
	// MaxDurationSeconds caps test durations accepted by Normalize and public APIs.
	MaxDurationSeconds = DefaultMaxDurationSeconds
)

// DisableLimits removes open-core throughput/duration caps for enterprise
// AEGIS-CORE deployments. Explicit authorization checks remain mandatory.
func DisableLimits() {
	MaxUsers = 100_000_000
	MaxRPS = 100_000_000
	MaxDurationSeconds = 365 * 24 * 60 * 60 // 1 year
}

// Profile is the load-shape configuration of a scenario: user count,
// duration, pacing and protocol options.
type Profile struct {
	Type        string `yaml:"type" json:"type"`
	Users       int    `yaml:"users" json:"users"`
	Duration    int    `yaml:"duration" json:"duration"`
	Warmup      int    `yaml:"warmup" json:"warmup"`
	RampUp      int    `yaml:"ramp_up" json:"ramp_up"`
	SpikeUsers  int    `yaml:"spike_users" json:"spike_users"`
	SpikeWarmup int    `yaml:"spike_warmup" json:"spike_warmup"`
	SpikeHold   int    `yaml:"spike_hold" json:"spike_hold"`
	WavePeriod  int    `yaml:"wave_period" json:"wave_period"`
	// Steps and StepDuration shape the "step" (staircase) profile: Steps holds
	// the concurrent user count of each stage, StepDuration is how many
	// seconds each stage is held.
	Steps        []int `yaml:"steps" json:"steps"`
	StepDuration int   `yaml:"step_duration" json:"step_duration"`
	// StopOnCrash ends a staircase run after the first held stage that crosses
	// a crash threshold, instead of continuing to hammer a site that already
	// fell over. Only meaningful with the step profile.
	StopOnCrash bool `yaml:"stop_on_crash" json:"stop_on_crash"`
	// CapacitySearch enables AIMD+binary-search convergence for breaking-point
	// mode. When set on a step profile with StopOnCrash, the engine probes up
	// with additive increase, backs off multiplicatively on a crash, then
	// binary-searches the safe/broken bracket to converge on the exact
	// concurrency threshold (within SearchAccuracy).
	CapacitySearch bool `yaml:"capacity_search" json:"capacity_search"`
	// SearchAccuracy is the target relative convergence interval for the
	// breaking-point binary search. 0.02 means converge within ±2%%. Zero uses
	// the default (0.02).
	SearchAccuracy float64 `yaml:"search_accuracy" json:"search_accuracy"`
	RPS            int     `yaml:"rps" json:"rps"`
	TargetRPS      int     `yaml:"target_rps" json:"target_rps"`
	Timeout        int     `yaml:"timeout" json:"timeout"`
	KeepAlive      *bool   `yaml:"keep_alive" json:"keep_alive"`
	Gate           bool    `yaml:"gate" json:"gate"`
	// CoordinatedOmission enables Gil Tene's coordinated-omission correction
	// for paced runs: when the generator falls behind its own arrival schedule
	// (every virtual user blocked on a slow response), the accumulated skew is
	// added back to the measured latency. Off by default; the reported numbers
	// change only when explicitly enabled.
	CoordinatedOmission bool  `yaml:"coordinated_omission" json:"coordinated_omission"`
	Http2               *bool `yaml:"http2" json:"http2"`
	// InsecureSkipVerify disables TLS certificate verification on engine
	// transports. It exists for self-signed lab/staging targets (the common
	// HTTP/3 case); production load tests must leave it off.
	InsecureSkipVerify bool   `yaml:"insecure_skip_verify" json:"insecure_skip_verify"`
	WAFEnabled         bool   `yaml:"waf_enabled" json:"waf_enabled"`
	TLSFingerprint     string `yaml:"tls_fingerprint" json:"tls_fingerprint"`
	RateLimitConfig    `yaml:"rate_limit" json:"rate_limit"`
}

// HTTP2Enabled reports whether HTTP/2 should be negotiated. The zero value
// (nil, not present in YAML) means "enabled" — Go's transport already attempts
// HTTP/2 by default. An explicit `http2: false` opts into HTTP/1.1 only.
func (p *Profile) HTTP2Enabled() bool {
	return p.Http2 == nil || *p.Http2
}

// Extract describes one value to capture from a step response into a
// named variable.
type Extract struct {
	Name string `yaml:"name" json:"name"`
	From string `yaml:"from" json:"from"`
	Path string `yaml:"path" json:"path"`
}

// RateLimitConfig holds the rate-limit simulation settings embedded in a
// Profile.
type RateLimitConfig struct {
	DefaultRPS   int           `yaml:"default_rps" json:"default_rps"`
	MaxBurst     int           `yaml:"max_burst" json:"max_burst"`
	IPRPS        int           `yaml:"ip_rps" json:"ip_rps"`
	IPBurst      int           `yaml:"ip_burst" json:"ip_burst"`
	SeenCacheTTL time.Duration `yaml:"seen_cache_ttl" json:"seen_cache_ttl"`
}

// Assertion validates a single property of a step response. Type is one of
// "status", "json_path" or "regex"; Value holds the expected value.
type Assertion struct {
	Type  string `yaml:"type" json:"type"`   // status | json_path | regex
	Value string `yaml:"value" json:"value"` // "200", "2xx", "data.token", regex pattern
}

// Step is one request (or one conditional branch) in a scenario.
type Step struct {
	Name       string            `yaml:"name" json:"name"`
	Type       string            `yaml:"type" json:"type"` // http (default) | http3 | ws | grpc | grpc-stream | tcp | udp | if | race_burst
	Method     string            `yaml:"method" json:"method"`
	URL        string            `yaml:"url" json:"url"`
	Headers    map[string]string `yaml:"headers" json:"headers"`
	Body       string            `yaml:"body" json:"body"`
	Extract    []Extract         `yaml:"extract" json:"extract"`
	Assertions []Assertion       `yaml:"assertions" json:"assertions"`
	Timeout    int               `yaml:"timeout" json:"timeout"`

	// Protocol-specific options (all optional; empty keeps protocol defaults).
	FrameType          string `yaml:"frame_type" json:"frame_type"`                     // ws: text (default) | binary
	GrpcMethod         string `yaml:"grpc_method" json:"grpc_method"`                   // grpc: "/pkg.Service/Method"; empty = health check
	GrpcStream         bool   `yaml:"grpc_stream" json:"grpc_stream"`                   // grpc: client-streaming RPC (body lines → SendMsg, then RecvMsg)
	AwaitResponse      bool   `yaml:"await_response" json:"await_response"`             // udp: wait for a reply and measure RTT
	Session            bool   `yaml:"session" json:"session"`                           // ws|tcp: keep one persistent connection per virtual user
	RaceConcurrency    int    `yaml:"race_concurrency" json:"race_concurrency"`         // race_burst: parallel transfer requests (default 8)
	RaceIdempotencyKey string `yaml:"race_idempotency_key" json:"race_idempotency_key"` // race_burst: Idempotency-Key reused across the burst

	// Control-flow (all optional; zero values keep the documented defaults).
	ThinkTime    float64 `yaml:"think_time" json:"think_time"`         // seconds to pause after this step (0.1 = 100ms)
	SkipOnError  bool    `yaml:"skip_on_error" json:"skip_on_error"`   // skip this step when the previous step errored (iteration continues)
	OnError      string  `yaml:"on_error" json:"on_error"`             // "continue" → next step; "stop" → abort iteration (default "stop")
	Retries      int     `yaml:"retries" json:"retries"`               // extra attempts on failure (default 0)
	RetryBackoff float64 `yaml:"retry_backoff" json:"retry_backoff"`   // seconds between retries (default 0.1)
	StopOnStatus string  `yaml:"stop_on_status" json:"stop_on_status"` // "4xx"|"5xx"|"2xx"|exact code: halt the entire run

	// Conditional branching (type: if).
	Condition string `yaml:"condition" json:"condition"` // "$var == v" | "$var != v" | "$var contains \"s\"" | "$var =~ re"
	Steps     []Step `yaml:"steps" json:"steps"`         // nested steps run when condition is true

	// Parsed at Normalize() time; never serialized (engine reads these).
	Cond            *Condition `yaml:"-" json:"-"`
	StopStatusLower int        `yaml:"-" json:"-"`
	StopStatusUpper int        `yaml:"-" json:"-"`
}

// Condition is a single comparison compiled from a step condition expression.
// Supported operators:
//
//	"=="        exact equality (numeric comparison when both sides parse as numbers)
//	"!="        inequality
//	"contains"  substring match
//	"=~"        regular-expression match
type Condition struct {
	Var      string `json:"var"`
	Op       string `json:"op"`
	Expected string `json:"expected"`
	re       *regexp.Regexp
}

var conditionRe = regexp.MustCompile(`^(\$\{\s*[A-Za-z0-9_.-]+\s*\}|\{\{\s*[A-Za-z0-9_.-]+\s*\}\}|[A-Za-z0-9_.-]+)\s*(==|!=|=~|contains)\s*(.+)$`)

// ParseCondition compiles a condition expression such as "${login_status} == 200".
// The variable may be written as ${var}, {{var}} or bare; the expected value may
// be quoted with " or '. Only a single comparison is supported (no AND/OR) so the
// semantics stay simple and predictable.
func ParseCondition(expr string) (*Condition, error) {
	s := strings.TrimSpace(expr)
	if s == "" {
		return nil, fmt.Errorf("empty condition")
	}
	m := conditionRe.FindStringSubmatch(s)
	if m == nil {
		return nil, fmt.Errorf("invalid condition %q: expected form \"$var == value\" (operators: ==, !=, contains, =~)", expr)
	}
	rawVal := strings.TrimSpace(m[3])
	// Reject obviously doubled operators such as "a === b" or "a !== b",
	// where the "value" looks like another operator token.
	if rawVal != "" && (rawVal[0] == '=' || rawVal[0] == '!' || rawVal[0] == '~') {
		return nil, fmt.Errorf("invalid condition %q: unexpected operator-like value %q", expr, rawVal)
	}
	c := &Condition{
		Var:      strings.Trim(m[1], "${} "),
		Op:       m[2],
		Expected: strings.Trim(rawVal, `"'`),
	}
	if c.Op == "=~" {
		re, err := regexp.Compile(c.Expected)
		if err != nil {
			return nil, fmt.Errorf("invalid condition regex %q: %w", c.Expected, err)
		}
		c.re = re
	}
	return c, nil
}

// Eval reports whether the condition holds against the given variables.
// A variable that is missing from the map evaluates to false for every operator.
func (c *Condition) Eval(vars map[string]string) bool {
	if c == nil {
		return false
	}
	actual, ok := vars[c.Var]
	if !ok {
		return false
	}
	switch c.Op {
	case "==":
		return compareValues(actual, c.Expected) == 0
	case "!=":
		return compareValues(actual, c.Expected) != 0
	case "contains":
		return strings.Contains(actual, c.Expected)
	case "=~":
		return c.re != nil && c.re.MatchString(actual)
	default:
		return false
	}
}

// compareValues compares two strings, numerically when both sides parse as
// floats (so "${status} == 200" holds for "200" and "200.0" alike).
func compareValues(a, b string) int {
	af, aerr := strconv.ParseFloat(strings.TrimSpace(a), 64)
	bf, berr := strconv.ParseFloat(strings.TrimSpace(b), 64)
	if aerr == nil && berr == nil {
		switch {
		case af < bf:
			return -1
		case af > bf:
			return 1
		default:
			return 0
		}
	}
	return strings.Compare(a, b)
}

// parseStatusMatcher compiles a stop_on_status spec ("4xx", "5xx", "2xx" or an
// exact code like "429") into an inclusive [lower, upper] status range. An empty
// spec disables the matcher (lower == upper == 0).
func parseStatusMatcher(spec string) (lower, upper int, err error) {
	switch strings.TrimSpace(spec) {
	case "":
		return 0, 0, nil
	case "2xx":
		return 200, 299, nil
	case "3xx":
		return 300, 399, nil
	case "4xx":
		return 400, 499, nil
	case "5xx":
		return 500, 599, nil
	}
	if code, perr := strconv.Atoi(strings.TrimSpace(spec)); perr == nil {
		if code < 100 || code > 599 {
			return 0, 0, fmt.Errorf("stop_on_status %q is out of range (100-599)", spec)
		}
		return code, code, nil
	}
	// "Nxx" pattern not covered by the classes above.
	if len(spec) == 3 && spec[1] == 'x' && spec[2] == 'x' && spec[0] >= '0' && spec[0] <= '9' {
		return 0, 0, fmt.Errorf("unsupported status class %q (use 2xx, 3xx, 4xx or 5xx)", spec)
	}
	return 0, 0, fmt.Errorf("invalid stop_on_status %q (use \"4xx\", \"5xx\", \"2xx\" or an exact code like \"429\")", spec)
}

// SLA defines pass/fail thresholds evaluated against aggregate results after
// a completed run. Any zero field disables that specific check. When an SLA
// is present and any check fails, the CLI exits with code 2 so CI/CD jobs can
// fail the pipeline on performance regressions.
type SLA struct {
	MaxP99Ms        float64 `yaml:"max_p99_ms" json:"max_p99_ms"`
	MaxAvgMs        float64 `yaml:"max_avg_ms" json:"max_avg_ms"`
	MaxErrorRatePct float64 `yaml:"max_error_rate_pct" json:"max_error_rate_pct"`
	MinRPS          float64 `yaml:"min_rps" json:"min_rps"`
}

// Normalize validates that every configured SLA threshold is finite and
// non-negative. YAML accepts ".nan" and ".inf" as floats; without the finite
// check they would reach the report evaluator and silently disable a gate.
func (s *SLA) Normalize() error {
	if s == nil {
		return nil
	}
	for name, v := range map[string]float64{
		"max_p99_ms":         s.MaxP99Ms,
		"max_avg_ms":         s.MaxAvgMs,
		"max_error_rate_pct": s.MaxErrorRatePct,
		"min_rps":            s.MinRPS,
	} {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return fmt.Errorf("sla.%s must be a finite number, got %v", name, v)
		}
		if v < 0 {
			return fmt.Errorf("sla.%s must be non-negative, got %v", name, v)
		}
	}
	return nil
}

// Empty reports whether no threshold is configured at all. Only an exact zero
// disables a check: NaN fails every comparison (`<= 0` included), so using
// `<= 0` here would let a malformed value masquerade as "no SLA configured".
func (s *SLA) Empty() bool {
	return s == nil || (s.MaxP99Ms == 0 && s.MaxAvgMs == 0 && s.MaxErrorRatePct == 0 && s.MinRPS == 0)
}

// Scenario is a complete load-test definition: target, load profile,
// ordered steps, variables and optional SLA thresholds.
type Scenario struct {
	Name               string            `yaml:"name" json:"name"`
	BaseURL            string            `yaml:"base_url" json:"base_url"`
	Profile            Profile           `yaml:"load_profile" json:"load_profile"`
	Steps              []Step            `yaml:"steps" json:"steps"`
	Variables          map[string]string `yaml:"variables" json:"variables"`
	SLA                *SLA              `yaml:"sla" json:"sla,omitempty"`
	PreWarm            bool              `yaml:"pre_warm" json:"pre_warm"`
	PreWarmConnections int               `yaml:"pre_warm_connections" json:"pre_warm_connections"`
	PreWarmTime        time.Duration     `yaml:"-" json:"-"`
}

// Normalize fills in profile defaults and validates all load parameters.
func (p *Profile) Normalize() error {
	if p.Type == "" {
		p.Type = ProfileSteady
	}
	// "burst" is sugar for steady + zero ramp-up: every virtual user starts
	// at t=0 and loops at maximum speed (no RPS cap) for a short window,
	// defaulting to 3 seconds. The transform happens before validation so the
	// rest of the pipeline only ever sees the steady shape.
	if p.Type == ProfileBurst {
		if p.Duration <= 0 {
			p.Duration = 3
		}
		p.Type = ProfileSteady
		p.RampUp = 0
	}
	switch p.Type {
	case ProfileSteady, ProfileSoak, ProfileLinearRamp, ProfileSpike, ProfileWave, ProfileConstantRPS, ProfileStep:
	default:
		return fmt.Errorf("unsupported load profile %q (use: %s, %s, %s, %s, %s, %s, %s, %s)", p.Type, ProfileSteady, ProfileSoak, ProfileLinearRamp, ProfileSpike, ProfileWave, ProfileConstantRPS, ProfileBurst, ProfileStep)
	}
	if p.StopOnCrash && p.Type != ProfileStep {
		return fmt.Errorf("stop_on_crash is only valid with the step profile")
	}
	if p.CapacitySearch {
		if p.Type != ProfileStep {
			return fmt.Errorf("capacity_search is only valid with the step profile")
		}
		if !p.StopOnCrash {
			p.StopOnCrash = true
		}
		if p.SearchAccuracy < 0 || p.SearchAccuracy > 1 {
			return fmt.Errorf("search_accuracy (%.4f) must be between 0 and 1", p.SearchAccuracy)
		}
		if p.SearchAccuracy == 0 {
			p.SearchAccuracy = 0.02
		}
	}

	// The staircase plan determines the concurrency ceiling and the run
	// length, so it is resolved before the generic defaults below.
	if p.Type == ProfileStep {
		if len(p.Steps) == 0 {
			p.Steps = []int{5, 10, 20, 40, 80}
		}
		maxUsers := 0
		for i, u := range p.Steps {
			if u < 1 {
				return fmt.Errorf("steps[%d] (%d) must be at least 1 user", i, u)
			}
			if u > MaxUsers {
				return fmt.Errorf("steps[%d] (%d) exceeds maximum of %d users", i, u, MaxUsers)
			}
			if u > maxUsers {
				maxUsers = u
			}
		}
		if p.StepDuration <= 0 {
			p.StepDuration = 10
		}
		if p.StepDuration > MaxDurationSeconds {
			return fmt.Errorf("step_duration (%d) exceeds maximum of %d seconds", p.StepDuration, MaxDurationSeconds)
		}
		p.Users = maxUsers
		p.Duration = len(p.Steps) * p.StepDuration
	}

	if p.Type == ProfileConstantRPS {
		if p.TargetRPS <= 0 {
			return fmt.Errorf("constant-rps profile requires target_rps > 0")
		}
		if p.TargetRPS > MaxRPS {
			return fmt.Errorf("target_rps (%d) exceeds maximum of %d", p.TargetRPS, MaxRPS)
		}
	} else {
		if p.Users < 1 {
			p.Users = 10
		}
		if p.Users > MaxUsers {
			return fmt.Errorf("users (%d) exceeds maximum of %d", p.Users, MaxUsers)
		}
	}
	if p.Duration <= 0 {
		p.Duration = 30
	}
	if p.Duration > MaxDurationSeconds {
		return fmt.Errorf("duration (%d) exceeds maximum of %d seconds (%d days)", p.Duration, MaxDurationSeconds, MaxDurationSeconds/(24*60*60))
	}
	if p.Warmup < 0 {
		p.Warmup = 0
	}
	if p.Warmup >= p.Duration {
		return fmt.Errorf("warmup (%ds) must be smaller than duration (%ds)", p.Warmup, p.Duration)
	}
	if p.Gate && p.Users < 2 {
		return fmt.Errorf("gate mode (race attack) requires at least 2 users firing simultaneously")
	}
	if p.RampUp <= 0 {
		p.RampUp = p.Duration / 2
		if p.RampUp < 1 {
			p.RampUp = 1
		}
	}
	if p.RampUp > MaxDurationSeconds {
		return fmt.Errorf("ramp_up (%d) exceeds maximum of %d seconds", p.RampUp, MaxDurationSeconds)
	}
	if p.RPS < 0 {
		return fmt.Errorf("rps (%d) must be non-negative", p.RPS)
	}
	if p.RPS > MaxRPS {
		return fmt.Errorf("rps (%d) exceeds maximum of %d", p.RPS, MaxRPS)
	}
	if p.Timeout <= 0 {
		p.Timeout = 5
	}
	if p.Timeout > MaxTimeoutSeconds {
		return fmt.Errorf("timeout (%d) exceeds maximum of %d seconds (%d minutes)", p.Timeout, MaxTimeoutSeconds, MaxTimeoutSeconds/60)
	}
	if p.Type == ProfileWave {
		if p.WavePeriod <= 0 {
			p.WavePeriod = p.Duration / 3
		}
		if p.WavePeriod < 1 {
			p.WavePeriod = 1
		}
		if p.WavePeriod > MaxDurationSeconds {
			return fmt.Errorf("wave_period (%d) exceeds maximum of %d seconds", p.WavePeriod, MaxDurationSeconds)
		}
	}
	if p.Type == ProfileSpike {
		if p.SpikeUsers <= 0 {
			p.SpikeUsers = p.Users * 10
		}
		if p.SpikeUsers > MaxUsers {
			return fmt.Errorf("spike_users (%d) exceeds maximum of %d", p.SpikeUsers, MaxUsers)
		}
		if p.SpikeWarmup < 0 {
			p.SpikeWarmup = 0
		}
		if p.SpikeWarmup > MaxDurationSeconds {
			return fmt.Errorf("spike_warmup (%d) exceeds maximum of %d seconds", p.SpikeWarmup, MaxDurationSeconds)
		}
		if p.SpikeHold <= 0 {
			p.SpikeHold = p.Duration
		}
		if p.SpikeHold > MaxDurationSeconds {
			return fmt.Errorf("spike_hold (%d) exceeds maximum of %d seconds", p.SpikeHold, MaxDurationSeconds)
		}
		if p.SpikeWarmup+p.SpikeHold > MaxDurationSeconds {
			return fmt.Errorf("spike total duration (warmup+hold = %d) exceeds maximum of %d seconds", p.SpikeWarmup+p.SpikeHold, MaxDurationSeconds)
		}
	}
	if !fingerprint.Profile(p.TLSFingerprint).Valid() {
		return fmt.Errorf("tls_fingerprint %q is not a known fingerprint (valid values: %s)",
			p.TLSFingerprint, strings.Join(fingerprint.Names(), ", "))
	}
	return nil
}

// TotalDuration returns the profile's full duration in seconds, including
// the warmup and hold phases of a spike.
func (p *Profile) TotalDuration() int {
	switch p.Type {
	case ProfileSpike:
		return p.SpikeWarmup + p.SpikeHold
	default:
		return p.Duration
	}
}

// IsConstantRPS reports whether this profile uses direct RPS targeting.
func (p *Profile) IsConstantRPS() bool {
	return p.Type == ProfileConstantRPS
}

// Normalize fills in defaults and validates the scenario profile, SLA
// and every step (recursing into conditional branches).
func (s *Scenario) Normalize() error {
	if s.Name == "" {
		s.Name = "unnamed"
	}
	if err := s.Profile.Normalize(); err != nil {
		return err
	}
	// pre_warm_connections drives make([]*prewarmClient, count) in the engine;
	// bound it here so an untrusted value cannot trigger a huge allocation.
	if s.PreWarmConnections < 0 {
		return fmt.Errorf("pre_warm_connections (%d) must be non-negative", s.PreWarmConnections)
	}
	if s.PreWarmConnections > MaxUsers {
		return fmt.Errorf("pre_warm_connections (%d) exceeds maximum of %d", s.PreWarmConnections, MaxUsers)
	}
	if err := s.SLA.Normalize(); err != nil {
		return err
	}
	if len(s.Steps) == 0 {
		return fmt.Errorf("scenario must define at least one step")
	}
	for i := range s.Steps {
		st := &s.Steps[i]
		if st.Name == "" {
			st.Name = fmt.Sprintf("step%d", i+1)
		}
		if err := normalizeStep(st, 0); err != nil {
			return err
		}
	}
	return nil
}

// maxStepNesting guards the recursion depth of type: if branches.
const maxStepNesting = 32

// normalizeStep validates a single step (or an if-branch) and fills in
// defaults, protocol aliases and parsed fields. It recurses for type: if.
func normalizeStep(st *Step, depth int) error {
	if depth > maxStepNesting {
		return fmt.Errorf("step %q: nesting exceeds maximum depth of %d", st.Name, maxStepNesting)
	}
	st.Type = strings.ToLower(strings.TrimSpace(st.Type))
	if st.Type == "" {
		st.Type = "http"
	}
	// "grpc-stream" is a convenience alias for type: grpc + grpc_stream: true.
	if st.Type == "grpc-stream" {
		st.Type = "grpc"
		st.GrpcStream = true
	}
	switch st.Type {
	case "race_burst":
		if st.Method == "" {
			st.Method = "POST"
		}
	case "http", "http3", "ws", "grpc", "tcp", "udp", "if":
	default:
		return fmt.Errorf("step %q: unsupported type %q (use http, http3, ws, grpc, grpc-stream, tcp, udp, if, race_burst)", st.Name, st.Type)
	}
	if st.GrpcStream && st.Type != "grpc" {
		return fmt.Errorf("step %q: grpc_stream is only valid on grpc steps", st.Name)
	}
	if st.Type == "if" {
		return normalizeIfStep(st, depth)
	}

	st.Method = strings.ToUpper(strings.TrimSpace(st.Method))
	if st.Method == "" {
		st.Method = "GET"
	}
	if st.URL == "" {
		return fmt.Errorf("step %q: url is required", st.Name)
	}
	if st.FrameType != "" {
		st.FrameType = strings.ToLower(strings.TrimSpace(st.FrameType))
		switch st.FrameType {
		case "text", "binary":
		default:
			return fmt.Errorf("step %q: unsupported frame_type %q (use text, binary)", st.Name, st.FrameType)
		}
	}
	if st.GrpcMethod != "" && !strings.HasPrefix(st.GrpcMethod, "/") {
		return fmt.Errorf("step %q: grpc_method must look like \"/package.Service/Method\"", st.Name)
	}
	if st.Type == "grpc" && st.GrpcStream && st.GrpcMethod == "" {
		return fmt.Errorf("step %q: grpc_stream requires grpc_method", st.Name)
	}
	if st.Type == "http" && !strings.Contains(st.URL, "://") && !strings.HasPrefix(st.URL, "/") {
		st.URL = "http://" + st.URL
	}
	if st.Type == "http3" {
		if !strings.Contains(st.URL, "://") && !strings.HasPrefix(st.URL, "/") {
			st.URL = "https://" + st.URL
		}
		if !strings.HasPrefix(st.URL, "https://") && !strings.HasPrefix(st.URL, "/") {
			return fmt.Errorf("step %q: http3 steps require an https URL (HTTP/3 is TLS-only), got %q", st.Name, st.URL)
		}
	}
	if st.Timeout < 0 {
		return fmt.Errorf("step %q: timeout (%d) must be non-negative", st.Name, st.Timeout)
	}
	if st.Timeout > MaxTimeoutSeconds {
		return fmt.Errorf("step %q: timeout (%d) exceeds maximum of %d seconds (%d minutes)", st.Name, st.Timeout, MaxTimeoutSeconds, MaxTimeoutSeconds/60)
	}
	if err := normalizeControlFlow(st); err != nil {
		return err
	}
	for j := range st.Extract {
		e := &st.Extract[j]
		if e.From == "" {
			e.From = "json"
		}
		switch e.From {
		case "json", "header", "body":
		default:
			return fmt.Errorf("step %q: unsupported extract.from %q (use json, header, body)", st.Name, e.From)
		}
	}
	for j := range st.Assertions {
		a := &st.Assertions[j]
		switch a.Type {
		case "status", "json_path", "regex":
		default:
			return fmt.Errorf("step %q: unsupported assertion type %q (use status, json_path, regex)", st.Name, a.Type)
		}
		if strings.TrimSpace(a.Value) == "" {
			return fmt.Errorf("step %q: assertion %q requires a non-empty value", st.Name, a.Type)
		}
	}
	return nil
}

// normalizeIfStep validates a type: if step: a parseable condition and at least
// one nested step, recursively normalized.
func normalizeIfStep(st *Step, depth int) error {
	if st.Condition == "" {
		return fmt.Errorf("step %q: type \"if\" requires a condition", st.Name)
	}
	cond, err := ParseCondition(st.Condition)
	if err != nil {
		return fmt.Errorf("step %q: %w", st.Name, err)
	}
	st.Cond = cond
	if len(st.Steps) == 0 {
		return fmt.Errorf("step %q: type \"if\" requires at least one nested step", st.Name)
	}
	for j := range st.Steps {
		n := &st.Steps[j]
		if n.Name == "" {
			n.Name = fmt.Sprintf("%s.%d", st.Name, j+1)
		}
		if err := normalizeStep(n, depth+1); err != nil {
			return err
		}
	}
	return normalizeControlFlow(st)
}

// normalizeControlFlow validates and defaults the control-flow fields shared by
// every step kind (think_time, retries, retry_backoff, on_error, stop_on_status).
func normalizeControlFlow(st *Step) error {
	if st.ThinkTime < 0 {
		return fmt.Errorf("step %q: think_time must be non-negative, got %v", st.Name, st.ThinkTime)
	}
	if st.Retries < 0 {
		return fmt.Errorf("step %q: retries must be non-negative, got %d", st.Name, st.Retries)
	}
	if st.RetryBackoff < 0 {
		return fmt.Errorf("step %q: retry_backoff must be non-negative, got %v", st.Name, st.RetryBackoff)
	}
	if st.OnError == "" {
		st.OnError = "stop"
	}
	switch st.OnError {
	case "continue", "stop":
	default:
		return fmt.Errorf("step %q: on_error must be \"continue\" or \"stop\", got %q", st.Name, st.OnError)
	}
	lower, upper, err := parseStatusMatcher(st.StopOnStatus)
	if err != nil {
		return fmt.Errorf("step %q: %w", st.Name, err)
	}
	st.StopStatusLower, st.StopStatusUpper = lower, upper
	return nil
}

// Load reads a YAML scenario from path and normalizes it. Reads are bounded to
// maxScenarioFileBytes so a malformed or oversized file cannot exhaust memory.
func Load(path string) (*Scenario, error) {
	cleanPath := filepath.Clean(path) // #nosec G304 -- path is an operator-selected scenario file
	f, err := os.Open(cleanPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	// Read one byte past the cap so an oversized file is detectable.
	data, err := io.ReadAll(io.LimitReader(f, maxScenarioFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxScenarioFileBytes {
		return nil, fmt.Errorf("scenario file %s exceeds maximum size of %d bytes", path, maxScenarioFileBytes)
	}
	sc := &Scenario{}
	if err := yaml.Unmarshal(data, sc); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if err := sc.Normalize(); err != nil {
		return nil, err
	}
	return sc, nil
}

// LoadJSON decodes a JSON scenario and normalizes it.
func LoadJSON(data []byte) (*Scenario, error) {
	sc := &Scenario{}
	if err := json.Unmarshal(data, sc); err != nil {
		return nil, err
	}
	if err := sc.Normalize(); err != nil {
		return nil, err
	}
	return sc, nil
}

// FindLimitSteps builds the staircase behind `--find-limit`: double the user
// count from start, capped at MaxUsers, with at most stages entries. One flag
// gives an operator a complete capacity plan without any arithmetic.
func FindLimitSteps(start, stages int) []int {
	if start < 1 {
		start = 1
	}
	if stages < 1 {
		stages = 1
	}
	// The loop below stops at MaxUsers, so it can never append more than the
	// doubling ladder's length (about 18 entries for MaxUsers = 100000).
	// Sizing the slice by the caller's stages value turned one request with
	// stages = 1e9 into an 8 GiB allocation that killed the process. Capping
	// the hint keeps huge inputs cheap; append still grows the slice if a
	// larger MaxUsers ever makes the ladder longer.
	capHint := stages
	if capHint > 32 {
		capHint = 32
	}
	out := make([]int, 0, capHint)
	v := start
	for len(out) < stages {
		if v > MaxUsers {
			v = MaxUsers
		}
		if len(out) == 0 || out[len(out)-1] != v {
			out = append(out, v)
		}
		if v >= MaxUsers {
			break
		}
		if v > MaxUsers/2 {
			v = MaxUsers
		} else {
			v *= 2
		}
	}
	return out
}
