package config

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp/syntax"
	"strings"
	"testing"
)

const sampleYAML = `
name: demo
base_url: http://localhost:8080
load_profile:
  type: linear-ramp
  users: 1000
  duration: 60
  ramp_up: 20
variables:
  tenant: acme
steps:
  - name: login
    method: post
    url: /api/login
    body: '{"u":"{{user}}"}'
    extract:
      - name: token
        from: json
        path: data.token
  - name: me
    url: /api/me
`

func TestLoadScenario(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scenario.yaml")
	if err := os.WriteFile(path, []byte(sampleYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	sc, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if sc.Name != "demo" {
		t.Errorf("name = %q", sc.Name)
	}
	if sc.BaseURL != "http://localhost:8080" {
		t.Errorf("base_url = %q", sc.BaseURL)
	}
	if sc.Profile.Type != ProfileLinearRamp {
		t.Errorf("profile type = %q", sc.Profile.Type)
	}
	if len(sc.Steps) != 2 {
		t.Fatalf("steps = %d, want 2", len(sc.Steps))
	}
	if sc.Steps[0].Method != "POST" {
		t.Errorf("method not normalized: %q", sc.Steps[0].Method)
	}
	if sc.Steps[1].Method != "GET" {
		t.Errorf("default method = %q, want GET", sc.Steps[1].Method)
	}
	if sc.Variables["tenant"] != "acme" {
		t.Errorf("variables = %v", sc.Variables)
	}
}

// TestSLANormalizeRejectsNonFinite pins F-02 at the configuration boundary:
// a YAML value such as .nan or .inf must be rejected with a field-specific
// error instead of silently disabling the gate.
func TestSLANormalizeRejectsNonFinite(t *testing.T) {
	fields := []struct {
		name string
		set  func(*SLA, float64)
	}{
		{"max_p99_ms", func(s *SLA, v float64) { s.MaxP99Ms = v }},
		{"max_avg_ms", func(s *SLA, v float64) { s.MaxAvgMs = v }},
		{"max_error_rate_pct", func(s *SLA, v float64) { s.MaxErrorRatePct = v }},
		{"min_rps", func(s *SLA, v float64) { s.MinRPS = v }},
	}
	for _, field := range fields {
		for _, v := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
			t.Run(fmt.Sprintf("%s=%v", field.name, v), func(t *testing.T) {
				// Arrange: one non-finite threshold, all others disabled.
				sla := &SLA{}
				field.set(sla, v)
				// Act
				err := sla.Normalize()
				// Assert
				if err == nil {
					t.Fatalf("Normalize accepted %v; want a finite-number error", v)
				}
				if !strings.Contains(err.Error(), field.name) {
					t.Errorf("error = %q; want it to name %q", err.Error(), field.name)
				}
				if !strings.Contains(err.Error(), "finite") {
					t.Errorf("error = %q; want an explicit finite error", err.Error())
				}
			})
		}
	}
}

// TestSLANormalizeKeepsNegativeRejection pins the pre-existing non-negative
// rule: CLI and YAML must agree that negative thresholds are invalid.
func TestSLANormalizeKeepsNegativeRejection(t *testing.T) {
	sla := &SLA{MinRPS: -5}
	err := sla.Normalize()
	if err == nil || !strings.Contains(err.Error(), "non-negative") {
		t.Errorf("Normalize(-5) error = %v; want a non-negative error", err)
	}
	if err := (&SLA{MaxP99Ms: 200, MinRPS: 500}).Normalize(); err != nil {
		t.Errorf("Normalize rejected valid thresholds: %v", err)
	}
}

// TestSLAEmptyTreatsNonFiniteAsConfigured pins that a non-finite threshold
// still counts as configured, so EvaluateSLA cannot drop the gate by calling
// Empty() and returning early.
func TestSLAEmptyTreatsNonFiniteAsConfigured(t *testing.T) {
	if !(&SLA{}).Empty() {
		t.Error("zero-value SLA should be empty")
	}
	for _, v := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		sla := &SLA{MaxP99Ms: v}
		if sla.Empty() {
			t.Errorf("SLA{MaxP99Ms: %v}.Empty() = true; want false", v)
		}
	}
}

// TestLoadRejectsNonFiniteSLA exercises the YAML path end-to-end: a scenario
// file containing .nan must fail to load, not produce an SLA-free run.
func TestLoadRejectsNonFiniteSLA(t *testing.T) {
	for _, value := range []string{".nan", ".inf", "-.inf"} {
		t.Run(value, func(t *testing.T) {
			yaml := fmt.Sprintf(`name: sla-nonfinite
base_url: http://localhost:8080
load_profile:
  users: 1
  duration: 1
steps:
  - url: /x
sla:
  max_p99_ms: %s
`, value)
			path := filepath.Join(t.TempDir(), "scenario.yaml")
			if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(path)
			if err == nil {
				t.Fatalf("Load accepted max_p99_ms: %s; want an error", value)
			}
			if !strings.Contains(err.Error(), "finite") {
				t.Errorf("Load error = %q; want an explicit finite error", err.Error())
			}
		})
	}
}

func TestNormalizeDefaults(t *testing.T) {
	sc := &Scenario{
		Steps: []Step{{URL: "/x"}},
	}
	if err := sc.Normalize(); err != nil {
		t.Fatal(err)
	}
	if sc.Profile.Type != ProfileSteady {
		t.Errorf("default profile = %q, want steady", sc.Profile.Type)
	}
	if sc.Profile.Users != 10 {
		t.Errorf("default users = %d, want 10", sc.Profile.Users)
	}
	if sc.Profile.Duration != 30 {
		t.Errorf("default duration = %d, want 30", sc.Profile.Duration)
	}
	if sc.Profile.Timeout != 5 {
		t.Errorf("default timeout = %d, want 5", sc.Profile.Timeout)
	}
	if sc.Name != "unnamed" {
		t.Errorf("default name = %q", sc.Name)
	}
	if sc.Steps[0].Name != "step1" {
		t.Errorf("default step name = %q", sc.Steps[0].Name)
	}
}

func TestNormalizeErrors(t *testing.T) {
	sc := &Scenario{Steps: []Step{{URL: "/x"}}, Profile: Profile{Type: "nope"}}
	if err := sc.Normalize(); err == nil {
		t.Error("expected error for unsupported profile")
	}

	sc2 := &Scenario{}
	if err := sc2.Normalize(); err == nil {
		t.Error("expected error for empty steps")
	}

	sc3 := &Scenario{Steps: []Step{{URL: ""}}}
	if err := sc3.Normalize(); err == nil {
		t.Error("expected error for empty step url")
	}

	sc4 := &Scenario{Steps: []Step{{URL: "/x", Extract: []Extract{{Name: "a", From: "xml", Path: "p"}}}}}
	if err := sc4.Normalize(); err == nil {
		t.Error("expected error for unsupported extract.from")
	}

	fp := &Scenario{Profile: Profile{Users: 10, TLSFingerprint: "nope"}, Steps: []Step{{URL: "/x", Timeout: 30}}}
	if err := fp.Normalize(); err == nil {
		t.Error("expected error for unknown tls_fingerprint")
	}
	fp = &Scenario{Profile: Profile{Users: 10, TLSFingerprint: "chrome"}, Steps: []Step{{URL: "/x", Timeout: 30}}}
	if err := fp.Normalize(); err != nil {
		t.Errorf("valid tls_fingerprint rejected: %v", err)
	}
}

func TestLoadBadFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(path, []byte(": bad: [yaml"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Error("expected parse error")
	}
	if _, err := Load(strings.Repeat("x", 0)); err == nil {
		t.Error("expected not-found error")
	}
}

func TestLoadJSON(t *testing.T) {
	jsonData := []byte(`{"name":"j","load_profile":{"type":"spike","users":5,"spike_users":100,"spike_warmup":1,"spike_hold":2},"steps":[{"url":"/x"}]}`)
	sc, err := LoadJSON(jsonData)
	if err != nil {
		t.Fatal(err)
	}
	if sc.Profile.Type != ProfileSpike {
		t.Errorf("profile = %q", sc.Profile.Type)
	}
	if sc.Profile.SpikeUsers != 100 {
		t.Errorf("spike_users = %d", sc.Profile.SpikeUsers)
	}
	if sc.Profile.TotalDuration() != 3 {
		t.Errorf("total duration = %d, want 3", sc.Profile.TotalDuration())
	}
}

func TestNormalizeResourceLimits(t *testing.T) {
	// duration must be capped (7 days).
	sc := &Scenario{Profile: Profile{Users: 10, Duration: MaxDurationSeconds + 1}, Steps: []Step{{URL: "/x"}}}
	if err := sc.Normalize(); err == nil {
		t.Error("expected error for duration above cap")
	}
	// timeout must be capped (5 minutes).
	sc = &Scenario{Profile: Profile{Users: 10, Timeout: MaxTimeoutSeconds + 1}, Steps: []Step{{URL: "/x"}}}
	if err := sc.Normalize(); err == nil {
		t.Error("expected error for timeout above cap")
	}
	// per-step timeout must be capped too.
	sc = &Scenario{Profile: Profile{Users: 10}, Steps: []Step{{URL: "/x", Timeout: MaxTimeoutSeconds + 1}}}
	if err := sc.Normalize(); err == nil {
		t.Error("expected error for step timeout above cap")
	}
	// spike total duration (warmup + hold) must be capped.
	sc = &Scenario{Profile: Profile{Type: ProfileSpike, Users: 10, SpikeUsers: 20, SpikeWarmup: MaxDurationSeconds, SpikeHold: 1}, Steps: []Step{{URL: "/x"}}}
	if err := sc.Normalize(); err == nil {
		t.Error("expected error for spike total duration above cap")
	}
	// sane large-but-allowed values must still normalize.
	sc = &Scenario{Profile: Profile{Users: 1000, Duration: 60, Timeout: 5}, Steps: []Step{{URL: "/x", Timeout: 30}}}
	if err := sc.Normalize(); err != nil {
		t.Fatalf("unexpected error for allowed values: %v", err)
	}
}

func TestNormalizeWaveProfile(t *testing.T) {
	sc := &Scenario{Profile: Profile{Type: ProfileWave, Users: 10, Duration: 60}, Steps: []Step{{URL: "/x"}}}
	if err := sc.Normalize(); err != nil {
		t.Fatal(err)
	}
	if sc.Profile.WavePeriod != 20 {
		t.Errorf("default wave_period = %d, want 20 (duration/3)", sc.Profile.WavePeriod)
	}
	sc = &Scenario{Profile: Profile{Type: ProfileWave, Users: 10, Duration: 60, WavePeriod: 15}, Steps: []Step{{URL: "/x"}}}
	if err := sc.Normalize(); err != nil {
		t.Fatal(err)
	}
	if sc.Profile.WavePeriod != 15 {
		t.Errorf("explicit wave_period = %d, want 15", sc.Profile.WavePeriod)
	}
}

func TestNormalizeSoakProfile(t *testing.T) {
	sc := &Scenario{Profile: Profile{Type: ProfileSoak, Users: 10, Duration: 60}, Steps: []Step{{URL: "/x"}}}
	if err := sc.Normalize(); err != nil {
		t.Fatal(err)
	}
	if sc.Profile.Type != ProfileSoak {
		t.Errorf("profile = %q, want soak", sc.Profile.Type)
	}
}

func TestNormalizeStepTypes(t *testing.T) {
	sc := &Scenario{Profile: Profile{Users: 10}, Steps: []Step{{URL: "/x"}}}
	if err := sc.Normalize(); err != nil {
		t.Fatal(err)
	}
	if sc.Steps[0].Type != "http" {
		t.Errorf("default step type = %q, want http", sc.Steps[0].Type)
	}

	for _, typ := range []string{"ws", "grpc", "tcp", "udp"} {
		sc = &Scenario{Profile: Profile{Users: 10}, Steps: []Step{{URL: "/x", Type: typ}}}
		if err := sc.Normalize(); err != nil {
			t.Errorf("step type %q should be allowed: %v", typ, err)
		}
	}

	sc = &Scenario{Profile: Profile{Users: 10}, Steps: []Step{{URL: "/x", Type: "ftp"}}}
	if err := sc.Normalize(); err == nil {
		t.Error("expected error for unsupported step type")
	}
}

func TestNormalizeAssertions(t *testing.T) {
	sc := &Scenario{
		Profile: Profile{Users: 10},
		Steps: []Step{{URL: "/x", Assertions: []Assertion{
			{Type: "status", Value: "200"},
			{Type: "json_path", Value: "data.token"},
			{Type: "regex", Value: "ok"},
		}}},
	}
	if err := sc.Normalize(); err != nil {
		t.Fatal(err)
	}
	if len(sc.Steps[0].Assertions) != 3 {
		t.Fatalf("assertions = %d, want 3", len(sc.Steps[0].Assertions))
	}

	sc = &Scenario{Profile: Profile{Users: 10}, Steps: []Step{{URL: "/x", Assertions: []Assertion{{Type: "wat", Value: "x"}}}}}
	if err := sc.Normalize(); err == nil {
		t.Error("expected error for unsupported assertion type")
	}

	sc = &Scenario{Profile: Profile{Users: 10}, Steps: []Step{{URL: "/x", Assertions: []Assertion{{Type: "status", Value: ""}}}}}
	if err := sc.Normalize(); err == nil {
		t.Error("expected error for empty assertion value")
	}
}

func TestNormalizeConstantRPS(t *testing.T) {
	// Valid constant-rps.
	sc := &Scenario{
		Profile: Profile{Type: ProfileConstantRPS, TargetRPS: 500, Duration: 60},
		Steps:   []Step{{URL: "/x"}},
	}
	if err := sc.Normalize(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sc.Profile.TargetRPS != 500 {
		t.Errorf("target_rps = %d, want 500", sc.Profile.TargetRPS)
	}
	if !sc.Profile.IsConstantRPS() {
		t.Error("IsConstantRPS should be true")
	}

	// Missing target_rps.
	sc = &Scenario{
		Profile: Profile{Type: ProfileConstantRPS},
		Steps:   []Step{{URL: "/x"}},
	}
	if err := sc.Normalize(); err == nil {
		t.Error("expected error for constant-rps without target_rps")
	}

	// target_rps exceeds max.
	sc = &Scenario{
		Profile: Profile{Type: ProfileConstantRPS, TargetRPS: MaxRPS + 1},
		Steps:   []Step{{URL: "/x"}},
	}
	if err := sc.Normalize(); err == nil {
		t.Error("expected error for target_rps above max")
	}
}

func TestNormalizeAddsSchemeForBareHosts(t *testing.T) {
	sc := &Scenario{
		Name: "scheme-test",
		Profile: Profile{
			Type:     ProfileSteady,
			Users:    2,
			Duration: 2,
			Timeout:  5,
		},
		Steps: []Step{
			{Method: "GET", URL: "localhost:9000"},
			{Method: "GET", URL: "/api/health"},
			{Method: "GET", URL: "https://secure.example.com"},
		},
	}
	if err := sc.Normalize(); err != nil {
		t.Fatal(err)
	}
	if sc.Steps[0].URL != "http://localhost:9000" {
		t.Errorf("bare host url = %q, want http://localhost:9000", sc.Steps[0].URL)
	}
	if sc.Steps[1].URL != "/api/health" {
		t.Errorf("relative url changed: %q", sc.Steps[1].URL)
	}
	if sc.Steps[2].URL != "https://secure.example.com" {
		t.Errorf("absolute url changed: %q", sc.Steps[2].URL)
	}
}

// TestNormalizeErrorsKeepCause pins F16: the step-level %w wrappers must keep
// errors.Is/As able to reach the underlying parse/compile failure.
func TestNormalizeErrorsKeepCause(t *testing.T) {
	t.Run("if condition regex chain", func(t *testing.T) {
		st := &Step{
			Name:      "cond",
			Type:      "if",
			Condition: `x =~ "["`,
			Steps:     []Step{{URL: "/x"}},
		}
		err := normalizeIfStep(st, 0)
		if err == nil {
			t.Fatal("expected invalid condition regex error")
		}
		var reErr *syntax.Error
		if !errors.As(err, &reErr) {
			t.Fatalf("regexp/syntax.Error lost from chain: %v", err)
		}
	})

	t.Run("stop_on_status chain", func(t *testing.T) {
		st := &Step{Name: "flow", StopOnStatus: "bogus"}
		err := normalizeControlFlow(st)
		if err == nil {
			t.Fatal("expected invalid stop_on_status error")
		}
		cause := errors.Unwrap(err)
		if cause == nil {
			t.Fatalf("stop_on_status cause lost from chain: %v", err)
		}
		if !strings.Contains(cause.Error(), "invalid stop_on_status") {
			t.Fatalf("unexpected cause %q", cause.Error())
		}
		if !strings.Contains(err.Error(), `step "flow"`) {
			t.Fatalf("step context lost from message: %q", err.Error())
		}
	})
}

func TestWarmupValidation(t *testing.T) {
	p := Profile{Type: ProfileSteady, Users: 5, Duration: 30, Warmup: 40}
	if err := p.Normalize(); err == nil {
		t.Error("expected error when warmup >= duration")
	}

	p = Profile{Type: ProfileSteady, Users: 5, Duration: 30, Warmup: -5}
	if err := p.Normalize(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if p.Warmup != 0 {
		t.Errorf("negative warmup = %d, want clamped to 0", p.Warmup)
	}
}

// TestNormalizePreWarmConnectionsBounds pins the bound on the value that drives
// make([]*prewarmClient, count) in the engine. An unbounded value panics/OOMs.
func TestNormalizePreWarmConnectionsBounds(t *testing.T) {
	newScenario := func(n int) *Scenario {
		return &Scenario{
			Profile:            Profile{Users: 10},
			Steps:              []Step{{URL: "/x"}},
			PreWarm:            true,
			PreWarmConnections: n,
		}
	}

	// At the cap the value is accepted.
	if err := newScenario(MaxUsers).Normalize(); err != nil {
		t.Fatalf("at-cap pre_warm_connections rejected: %v", err)
	}
	// Just over the cap is rejected.
	if err := newScenario(MaxUsers + 1).Normalize(); err == nil {
		t.Error("expected error for pre_warm_connections above cap")
	}
	// The crafted max-int value must be rejected before any allocation.
	if err := newScenario(int(^uint(0) >> 1)).Normalize(); err == nil {
		t.Error("expected error for max-int pre_warm_connections")
	}
	// Negative values are rejected (rather than silently treated as "auto").
	if err := newScenario(-1).Normalize(); err == nil {
		t.Error("expected error for negative pre_warm_connections")
	}
}

// TestNormalizeDurationFieldBounds pins the upper bounds on ramp_up and
// wave_period. Both are converted to time.Duration seconds in the engine, so an
// oversized value would wrap; wave_period is also used as a divisor.
func TestNormalizeDurationFieldBounds(t *testing.T) {
	sc := &Scenario{
		Profile: Profile{Type: ProfileLinearRamp, Users: 10, Duration: 60, RampUp: MaxDurationSeconds + 1},
		Steps:   []Step{{URL: "/x"}},
	}
	if err := sc.Normalize(); err == nil {
		t.Error("expected error for ramp_up above cap")
	}

	sc = &Scenario{
		Profile: Profile{Type: ProfileWave, Users: 10, Duration: 60, WavePeriod: MaxDurationSeconds + 1},
		Steps:   []Step{{URL: "/x"}},
	}
	if err := sc.Normalize(); err == nil {
		t.Error("expected error for wave_period above cap")
	}

	// A max-int wave_period must be rejected, not wrapped into a small divisor.
	sc = &Scenario{
		Profile: Profile{Type: ProfileWave, Users: 10, Duration: 60, WavePeriod: int(^uint(0) >> 1)},
		Steps:   []Step{{URL: "/x"}},
	}
	if err := sc.Normalize(); err == nil {
		t.Error("expected error for max-int wave_period")
	}

	// Missing/zero/negative values keep the existing defaulting behavior.
	sc = &Scenario{
		Profile: Profile{Type: ProfileLinearRamp, Users: 10, Duration: 60, RampUp: -1},
		Steps:   []Step{{URL: "/x"}},
	}
	if err := sc.Normalize(); err != nil {
		t.Fatalf("negative ramp_up should default: %v", err)
	}
	if sc.Profile.RampUp != 30 {
		t.Errorf("defaulted ramp_up = %d, want 30", sc.Profile.RampUp)
	}

	sc = &Scenario{
		Profile: Profile{Type: ProfileWave, Users: 10, Duration: 60, WavePeriod: 0},
		Steps:   []Step{{URL: "/x"}},
	}
	if err := sc.Normalize(); err != nil {
		t.Fatalf("zero wave_period should default: %v", err)
	}
	if sc.Profile.WavePeriod != 20 {
		t.Errorf("defaulted wave_period = %d, want 20", sc.Profile.WavePeriod)
	}
}

// TestNormalizeNegativeStepTimeout pins the lower bound on per-step timeouts.
func TestNormalizeNegativeStepTimeout(t *testing.T) {
	sc := &Scenario{
		Profile: Profile{Users: 10},
		Steps:   []Step{{URL: "/x", Timeout: -1}},
	}
	if err := sc.Normalize(); err == nil {
		t.Error("expected error for negative step timeout")
	}

	// Zero still means "use the profile-level default".
	sc = &Scenario{
		Profile: Profile{Users: 10},
		Steps:   []Step{{URL: "/x", Timeout: 0}},
	}
	if err := sc.Normalize(); err != nil {
		t.Fatalf("zero step timeout should be allowed: %v", err)
	}
}

// TestLoadRejectsOversizedFile pins the bounded read in Load. The sparse file
// costs almost no disk space, but Load still sees a file above the cap.
func TestLoadRejectsOversizedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "huge.yaml")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(int64(maxScenarioFileBytes) + 1); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	_, err = Load(path)
	if err == nil {
		t.Fatal("expected error for oversized scenario file")
	}
	if !strings.Contains(err.Error(), "exceeds maximum size") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestNormalizeStepProfile(t *testing.T) {
	p := Profile{Type: ProfileStep, Steps: []int{5, 10, 20}, StepDuration: 3}
	if err := p.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if p.Users != 20 {
		t.Errorf("users = %d, want 20 (the highest stage)", p.Users)
	}
	if p.Duration != 9 {
		t.Errorf("duration = %d, want 9 (3 stages x 3s)", p.Duration)
	}
	if p.TotalDuration() != 9 {
		t.Errorf("total duration = %d, want 9", p.TotalDuration())
	}
}

func TestNormalizeStepProfileDefaults(t *testing.T) {
	p := Profile{Type: ProfileStep}
	if err := p.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if len(p.Steps) == 0 {
		t.Fatal("default steps were not filled")
	}
	if p.StepDuration != 10 {
		t.Errorf("step_duration = %d, want 10", p.StepDuration)
	}
	if p.Duration != len(p.Steps)*10 {
		t.Errorf("duration = %d, want %d", p.Duration, len(p.Steps)*10)
	}
}

func TestNormalizeStepProfileRejectsBadPlan(t *testing.T) {
	for name, p := range map[string]Profile{
		"zero stage":   {Type: ProfileStep, Steps: []int{5, 0}, StepDuration: 5},
		"huge stage":   {Type: ProfileStep, Steps: []int{MaxUsers + 1}, StepDuration: 5},
		"too long run": {Type: ProfileStep, Steps: []int{10}, StepDuration: MaxDurationSeconds + 1},
	} {
		t.Run(name, func(t *testing.T) {
			if err := p.Normalize(); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

// TestRaceBurstStepNormalizes keeps the new step type in the documented set
// and defaults its method to POST.
func TestRaceBurstStepNormalizes(t *testing.T) {
	sc := &Scenario{
		Name:    "race",
		BaseURL: "http://127.0.0.1:1",
		Profile: Profile{Type: ProfileSteady, Users: 1, Duration: 1},
		Steps: []Step{{
			Name: "burst", Type: "race_burst", URL: "/transfer",
			Body: `{"amount":1}`, RaceConcurrency: 4, RaceIdempotencyKey: "k1",
		}},
	}
	if err := sc.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	st := sc.Steps[0]
	if st.Type != "race_burst" || st.Method != "POST" || st.RaceConcurrency != 4 || st.RaceIdempotencyKey != "k1" {
		t.Fatalf("step = %+v", st)
	}
}
