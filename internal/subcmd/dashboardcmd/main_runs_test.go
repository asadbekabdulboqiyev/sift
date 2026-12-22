package dashboardcmd

// main_runs_test.go — coverage for the dashboard's run plumbing:
// scenarioFromConfig, startRun/stopRun (including the duplicate-start guard and
// invalid-config rejection) and streamTelemetry.
//
// Runs target a loopback httptest server with a 1-second profile so the suite
// stays fast and needs no external network.

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/config"
	"github.com/asadbekabdulboqiyev/sift/internal/dashboard"
	"github.com/asadbekabdulboqiyev/sift/internal/engine"
	prom "github.com/asadbekabdulboqiyev/sift/internal/metrics/exporter"
)

func TestScenarioFromConfigDefaults(t *testing.T) {
	sc, err := scenarioFromConfig(&dashboard.RunConfig{TargetURL: "http://127.0.0.1:1/health"})
	if err != nil {
		t.Fatalf("scenarioFromConfig: %v", err)
	}
	if sc.Profile.Type != config.ProfileSteady {
		t.Errorf("profile = %q, want %q", sc.Profile.Type, config.ProfileSteady)
	}
	if sc.Profile.Users != 10 || sc.Profile.Duration != 30 {
		t.Errorf("users/duration = %d/%d, want 10/30", sc.Profile.Users, sc.Profile.Duration)
	}
	if len(sc.Steps) != 1 || sc.Steps[0].Method != "GET" {
		t.Errorf("steps = %+v, want one GET step", sc.Steps)
	}
}

func TestScenarioFromConfigConstantRPS(t *testing.T) {
	sc, err := scenarioFromConfig(&dashboard.RunConfig{
		TargetURL: "http://127.0.0.1:1/health",
		Profile:   config.ProfileConstantRPS,
		RateLimit: 50,
		Method:    "post",
	})
	if err != nil {
		t.Fatalf("scenarioFromConfig(constant-rps): %v", err)
	}
	if sc.Profile.TargetRPS != 50 || sc.Profile.RPS != 50 {
		t.Errorf("target_rps/rps = %d/%d, want 50/50", sc.Profile.TargetRPS, sc.Profile.RPS)
	}
	if sc.Steps[0].Method != "POST" {
		t.Errorf("method = %q, want POST", sc.Steps[0].Method)
	}
}

func TestScenarioFromConfigRequiresTarget(t *testing.T) {
	if _, err := scenarioFromConfig(&dashboard.RunConfig{}); err == nil {
		t.Fatal("scenarioFromConfig(no target) = nil error, want an error")
	}
}

func TestScenarioFromConfigRejectsUnknownProfile(t *testing.T) {
	_, err := scenarioFromConfig(&dashboard.RunConfig{
		TargetURL: "http://127.0.0.1:1/health",
		Profile:   "warp-speed",
	})
	if err == nil {
		t.Fatal("scenarioFromConfig(unknown profile) = nil error, want an error")
	}
}

func TestStartRunDuplicateIsIgnored(t *testing.T) {
	srv := dashboard.NewServer()
	bridge := dashboard.NewEngineBridge(srv)
	var mu sync.Mutex
	var cancel context.CancelFunc
	active := true // pretend a run is already in flight

	startRun(bridge, srv, prom.NewMetrics(), &mu, &active, &cancel, map[string]interface{}{})
	if !active {
		t.Error("startRun duplicate start cleared runActive, want it untouched")
	}
}

func TestStartRunInvalidConfigMarksInactive(t *testing.T) {
	srv := dashboard.NewServer()
	bridge := dashboard.NewEngineBridge(srv)
	var mu sync.Mutex
	var cancel context.CancelFunc
	active := false

	startRun(bridge, srv, prom.NewMetrics(), &mu, &active, &cancel, map[string]interface{}{
		"config": dashboard.RunConfig{Users: 2, DurationSeconds: 1},
	})
	mu.Lock()
	got := active
	mu.Unlock()
	if got {
		t.Error("startRun with an invalid config left runActive set")
	}
	if cancel != nil {
		t.Error("startRun with an invalid config installed a cancel func")
	}
}

func TestStartRunCompletesAndStreams(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()

	srv := dashboard.NewServer()
	bridge := dashboard.NewEngineBridge(srv)
	var mu sync.Mutex
	var cancel context.CancelFunc
	active := false

	startRun(bridge, srv, prom.NewMetrics(), &mu, &active, &cancel, map[string]interface{}{
		"config": dashboard.RunConfig{
			TargetURL:       target.URL,
			Users:           2,
			DurationSeconds: 1,
			Method:          "GET",
		},
	})

	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		done := !active && cancel == nil
		mu.Unlock()
		if done {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("startRun did not finish its 1s run within 20s")
}

func TestStartRunRawMapConfig(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()

	srv := dashboard.NewServer()
	bridge := dashboard.NewEngineBridge(srv)
	var mu sync.Mutex
	var cancel context.CancelFunc
	active := false

	startRun(bridge, srv, prom.NewMetrics(), &mu, &active, &cancel, map[string]interface{}{
		"config": map[string]interface{}{
			"target_url":       target.URL,
			"users":            float64(1),
			"duration_seconds": float64(1),
			"method":           "GET",
			"headers":          map[string]interface{}{"X-Test": "1"},
		},
	})
	// The raw-map branch should parse the target and start a real run.
	mu.Lock()
	started := active || cancel != nil
	mu.Unlock()
	if !started {
		t.Error("startRun(raw map config) did not start a run")
	}

	stopRun(bridge, &mu, &cancel)
	if !bridge.IsStopped() {
		t.Error("stopRun did not mark the bridge stopped")
	}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		done := !active
		mu.Unlock()
		if done {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("stopped run did not finish within 20s")
}

func TestStopRunWithoutCancel(t *testing.T) {
	srv := dashboard.NewServer()
	bridge := dashboard.NewEngineBridge(srv)
	var mu sync.Mutex
	var cancel context.CancelFunc
	// No active run: stopRun must tolerate a nil cancel func.
	stopRun(bridge, &mu, &cancel)
}

func TestStreamTelemetryStops(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	eng, err := engineForURL(t, target.URL)
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}

	srv := dashboard.NewServer()
	bridge := dashboard.NewEngineBridge(srv)
	stop := make(chan struct{})
	done := make(chan struct{})

	runCtx, cancelRun := context.WithCancel(context.Background())
	defer cancelRun()
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_, _ = eng.Run(runCtx, engine.RunOptions{Quiet: true, Out: io.Discard})
	}()
	go streamTelemetry(bridge, eng, prom.NewMetrics(), stop, done)

	// Let at least two 500ms ticks land so the snapshot branch runs.
	time.Sleep(1200 * time.Millisecond)
	close(stop)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("streamTelemetry did not return after stop closed")
	}
	cancelRun()
	<-runDone
}

func TestStreamTelemetryNilMetrics(t *testing.T) {
	eng, err := engineForURL(t, "http://127.0.0.1:1/health")
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	srv := dashboard.NewServer()
	bridge := dashboard.NewEngineBridge(srv)
	stop := make(chan struct{})
	done := make(chan struct{})
	go streamTelemetry(bridge, eng, nil, stop, done)
	close(stop)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("streamTelemetry(nil metrics) did not return")
	}
}

// engineForURL builds a 1-user/1-second engine aimed at url.
func engineForURL(t *testing.T, url string) (*engine.Engine, error) {
	t.Helper()
	sc, err := scenarioFromConfig(&dashboard.RunConfig{
		TargetURL:       url,
		Users:           1,
		DurationSeconds: 1,
	})
	if err != nil {
		return nil, err
	}
	return engine.New(sc)
}

func TestScenarioFromConfigStepPlan(t *testing.T) {
	sc, err := scenarioFromConfig(&dashboard.RunConfig{
		TargetURL:    "http://127.0.0.1:1/health",
		Profile:      config.ProfileStep,
		Steps:        []int{3, 6, 12},
		StepDuration: 2,
	})
	if err != nil {
		t.Fatalf("scenarioFromConfig(step): %v", err)
	}
	if sc.Profile.Type != config.ProfileStep {
		t.Errorf("profile = %q, want %q", sc.Profile.Type, config.ProfileStep)
	}
	if len(sc.Profile.Steps) != 3 || sc.Profile.Steps[2] != 12 {
		t.Errorf("steps = %v, want [3 6 12]", sc.Profile.Steps)
	}
	if sc.Profile.Users != 12 {
		t.Errorf("users = %d, want the highest stage 12", sc.Profile.Users)
	}
	if sc.Profile.Duration != 6 {
		t.Errorf("duration = %d, want 3 stages x 2s = 6", sc.Profile.Duration)
	}
}

// TestScenarioFromConfigFindLimitBattery checks the one-checkbox capacity scan:
// for 100 starting user counts, FindLimit overrides a steady profile into a
// doubling staircase that stops on crash, whatever Steps the operator typed.
func TestScenarioFromConfigFindLimitBattery(t *testing.T) {
	for i := 0; i < 100; i++ {
		users := 1 + i*13%500
		sc, err := scenarioFromConfig(&dashboard.RunConfig{
			TargetURL: "http://127.0.0.1:1/health",
			Users:     users,
			Profile:   config.ProfileSteady,
			Steps:     []int{3, 3, 3},
			FindLimit: true,
		})
		if err != nil {
			t.Fatalf("users=%d: scenarioFromConfig: %v", users, err)
		}
		if sc.Profile.Type != config.ProfileStep {
			t.Fatalf("users=%d: profile = %q, want step", users, sc.Profile.Type)
		}
		want := config.FindLimitSteps(users, 8)
		if len(sc.Profile.Steps) != len(want) {
			t.Fatalf("users=%d: steps = %v, want %v", users, sc.Profile.Steps, want)
		}
		for k := range want {
			if sc.Profile.Steps[k] != want[k] {
				t.Fatalf("users=%d: steps = %v, want %v", users, sc.Profile.Steps, want)
			}
		}
		if !sc.Profile.StopOnCrash {
			t.Fatalf("users=%d: FindLimit did not enable StopOnCrash", users)
		}
		if sc.Profile.StepDuration < 1 {
			t.Fatalf("users=%d: step duration = %d, want >= 1", users, sc.Profile.StepDuration)
		}
	}
}

// TestFindLimitHonoursRequestedStages pins the optional stage count: the
// generated staircase has exactly the requested number of stages, and an
// absent or invalid count keeps the historical 8. The browser field must
// survive the map round-trip too.
func TestFindLimitHonoursRequestedStages(t *testing.T) {
	cases := []struct{ in, want int }{{0, 8}, {-3, 8}, {1, 1}, {3, 3}, {5, 5}, {12, 12}}
	for _, tc := range cases {
		sc, err := scenarioFromConfig(&dashboard.RunConfig{
			TargetURL: "http://127.0.0.1:1/health",
			Users:     10,
			FindLimit: true,
			Stages:    tc.in,
		})
		if err != nil {
			t.Fatalf("stages=%d: scenarioFromConfig: %v", tc.in, err)
		}
		if len(sc.Profile.Steps) != tc.want {
			t.Fatalf("stages=%d: plan = %v, want %d stages", tc.in, sc.Profile.Steps, tc.want)
		}

		c := &dashboard.RunConfig{Users: 10, FindLimit: true, Stages: tc.in, StepDuration: 10}
		applyFindLimitPlan(c)
		if len(c.Steps) != tc.want {
			t.Fatalf("stages=%d: progress plan = %v, want %d stages", tc.in, c.Steps, tc.want)
		}
	}

	if got := runConfigFromMap(map[string]interface{}{"stages": float64(5)}).Stages; got != 5 {
		t.Fatalf("runConfigFromMap stages = %d, want 5", got)
	}
	if got := runConfigFromMap(map[string]interface{}{}).Stages; got != 8 {
		t.Fatalf("runConfigFromMap default stages = %d, want 8", got)
	}
}

// TestRunConfigFromMapKeepsEveryField is the regression test for a field that
// was decoded from the browser but dropped on the way to the bridge: the map
// reconstruction must carry every browser-settable option, find_limit included.
func TestRunConfigFromMapKeepsEveryField(t *testing.T) {
	m := map[string]interface{}{
		"target_url":       "http://127.0.0.1:8090/",
		"users":            float64(7),
		"duration_seconds": float64(9),
		"method":           "post",
		"rate_limit":       float64(12),
		"profile":          "step",
		"steps":            []interface{}{float64(5), float64(10), float64(20)},
		"step_duration":    float64(2),
		"find_limit":       true,
		"tls_fingerprint":  "chrome",
		"body":             `{"a":1}`,
		"headers":          map[string]interface{}{"X-Test": "yes"},
	}
	c := runConfigFromMap(m)
	if c.TargetURL != "http://127.0.0.1:8090/" || c.Users != 7 || c.DurationSeconds != 9 ||
		c.Method != "post" || c.RateLimit != 12 || c.Profile != "step" ||
		c.StepDuration != 2 || !c.FindLimit || c.TLSFingerprint != "chrome" || c.Body != `{"a":1}` {
		t.Fatalf("runConfigFromMap lost a field: %+v", c)
	}
	if len(c.Steps) != 3 || c.Steps[0] != 5 || c.Steps[2] != 20 {
		t.Fatalf("steps = %v", c.Steps)
	}
	if c.Headers["X-Test"] != "yes" {
		t.Fatalf("headers = %v", c.Headers)
	}
	if runConfigFromMap(map[string]interface{}{}).FindLimit {
		t.Fatal("find_limit defaulted to true")
	}
}

// TestApplyFindLimitPlanBattery checks that the progress duration matches the
// staircase that actually runs: for 100 starting user counts, find_limit
// generates the doubling plan, forces the step profile, and sets the duration
// to stages x stage length instead of trusting the duration field.
func TestApplyFindLimitPlanBattery(t *testing.T) {
	for i := 0; i < 100; i++ {
		users := i*11%1000 - 5 // includes zero and negative
		stageLen := i % 12     // includes zero (defaults to 10)
		c := &dashboard.RunConfig{
			Users:           users,
			FindLimit:       true,
			StepDuration:    stageLen,
			DurationSeconds: 1, // must be replaced
			Profile:         config.ProfileSteady,
			Steps:           []int{3, 3, 3},
		}
		applyFindLimitPlan(c)
		u := users
		if u <= 0 {
			u = 10
		}
		want := config.FindLimitSteps(u, 8)
		if c.Profile != config.ProfileStep {
			t.Fatalf("users=%d: profile = %q", users, c.Profile)
		}
		if len(c.Steps) != len(want) {
			t.Fatalf("users=%d: steps = %v, want %v", users, c.Steps, want)
		}
		sl := stageLen
		if sl <= 0 {
			sl = 10
		}
		if c.DurationSeconds != len(want)*sl {
			t.Fatalf("users=%d stageLen=%d: duration = %d, want %d", users, stageLen, c.DurationSeconds, len(want)*sl)
		}
	}
	// Without find_limit the duration still follows the held plan.
	c := &dashboard.RunConfig{Profile: config.ProfileStep, Steps: []int{5, 10}, StepDuration: 2}
	applyFindLimitPlan(c)
	if c.DurationSeconds != 4 {
		t.Fatalf("plain step duration = %d, want 4", c.DurationSeconds)
	}
}

func TestScenarioFromConfigHTTP3(t *testing.T) {
	sc, err := scenarioFromConfig(&dashboard.RunConfig{
		TargetURL:          "https://127.0.0.1:8443/hello",
		Protocol:           "http3",
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("scenarioFromConfig(http3): %v", err)
	}
	if len(sc.Steps) != 1 || sc.Steps[0].Type != "http3" {
		t.Fatalf("steps = %+v, want one http3 step", sc.Steps)
	}
	if !sc.Profile.InsecureSkipVerify {
		t.Error("profile insecure_skip_verify = false, want true")
	}

	// HTTP/3 over plain http must be refused by scenario validation.
	if _, err := scenarioFromConfig(&dashboard.RunConfig{
		TargetURL: "http://127.0.0.1:8443/hello",
		Protocol:  "http3",
	}); err == nil {
		t.Fatal("http3 with http:// target: expected error, got nil")
	}

	// Unknown protocols are refused, not silently downgraded to HTTP.
	if _, err := scenarioFromConfig(&dashboard.RunConfig{
		TargetURL: "https://127.0.0.1:8443/hello",
		Protocol:  "quic-udp-bogus",
	}); err == nil {
		t.Fatal("bogus protocol: expected error, got nil")
	}

	// Default protocol stays the historical HTTP step.
	sc, err = scenarioFromConfig(&dashboard.RunConfig{TargetURL: "http://127.0.0.1:1/health"})
	if err != nil {
		t.Fatalf("scenarioFromConfig(default): %v", err)
	}
	if sc.Steps[0].Type != "http" {
		t.Errorf("default step type = %q, want http", sc.Steps[0].Type)
	}
}

func TestRunConfigFromMapHTTP3(t *testing.T) {
	cfg := runConfigFromMap(map[string]interface{}{
		"target_url":           "https://127.0.0.1:8443/hello",
		"protocol":             "http3",
		"insecure_skip_verify": true,
		"users":                float64(5),
	})
	if cfg.Protocol != "http3" {
		t.Errorf("protocol = %q, want http3 (map conversion must not drop it)", cfg.Protocol)
	}
	if !cfg.InsecureSkipVerify {
		t.Error("insecure_skip_verify dropped by map conversion")
	}
	sc, err := scenarioFromConfig(cfg)
	if err != nil {
		t.Fatalf("scenarioFromConfig: %v", err)
	}
	if len(sc.Steps) != 1 || sc.Steps[0].Type != "http3" {
		t.Fatalf("steps = %+v, want one http3 step", sc.Steps)
	}
}
