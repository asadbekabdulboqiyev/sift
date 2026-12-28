package audit360

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type fakeTel struct {
	errors map[string]uint64
	codes  map[int]uint64
	total  uint64
}

func (f fakeTel) Errors() map[string]uint64   { return f.errors }
func (f fakeTel) StatusCodes() map[int]uint64 { return f.codes }
func (f fakeTel) TotalErrors() uint64         { return f.total }

func TestDetectClientLimited_SmallSampleTransportStorm(t *testing.T) {
	tel := fakeTel{errors: map[string]uint64{"timeout": 10}, codes: map[int]uint64{}, total: 10}
	limited, share := detectClientLimited(tel, 10, 100)
	if !limited || share < 99 {
		t.Fatalf("expected client-limited small sample, got limited=%v share=%v", limited, share)
	}
}

func TestDetectClientLimited_Target5xxNotClientLimited(t *testing.T) {
	tel := fakeTel{errors: map[string]uint64{"timeout": 8}, codes: map[int]uint64{500: 30, 200: 70}, total: 8}
	limited, _ := detectClientLimited(tel, 100, 8)
	if limited {
		t.Fatal("5xx-dominant responses should not be classified as client-limited")
	}
}

func TestDetectClientLimited_ConnectionErrorsAreNotClientLimited(t *testing.T) {
	// Connection refused/reset under load is often target overload, not a runner/network limit.
	tel := fakeTel{errors: map[string]uint64{"connection_error": 90, "timeout": 10}, codes: map[int]uint64{200: 10}, total: 100}
	limited, _ := detectClientLimited(tel, 110, 90)
	if limited {
		t.Fatal("connection-error-dominant failures should not be classified as client-limited")
	}
}

func TestBuildCapacitySummary_ExpectedCases(t *testing.T) {
	tests := []struct {
		name string
		rep  Audit360Report
		want string
	}{
		{
			name: "blocked",
			rep:  Audit360Report{CapacityBlocked: true, BlockedStatus: 403, BlockedSharePct: 98.4},
			want: "Capacity could not be measured: target blocked audit traffic (HTTP 403, 98.4% blocked). No freeze/crash threshold claimed.",
		},
		{
			name: "skipped",
			rep:  Audit360Report{LoadTestSkipped: true},
			want: "Capacity prediction/measurement not run (load stage skipped). Run a load test or full 360 audit to estimate safe RPS and freeze/overload point.",
		},
		{
			name: "unavailable",
			rep:  Audit360Report{},
			want: "Capacity measurement unavailable. Run a load test to estimate safe RPS and when the system may slow down, freeze, or return errors.",
		},
		{
			name: "limited_with_peak",
			rep:  Audit360Report{LoadTestAvailable: true, CapacityMeasurementLimited: true, MaxObservedRPS: 120.4, MaxObservedUsers: 80, PeakP99MS: 950, PeakErrorRatePct: 2.5},
			want: "Capacity measurement limited (no breaking point confirmed). Peak observed: 120 RPS, 80 users, p99 950 ms, errors 2.50%. System may freeze/overload beyond observed range.",
		},
		{
			name: "limited_no_peak",
			rep:  Audit360Report{LoadTestAvailable: true, CapacityMeasurementLimited: true},
			want: "Capacity measurement limited. No reliable freeze/overload threshold confirmed.",
		},
		{
			name: "breached_with_safe_rps",
			rep:  Audit360Report{LoadTestAvailable: true, BreakingPointReached: true, BreakingPointUsers: 250, MaxSafeRPS: 41.6},
			want: "Breaking point reached around 250 users. Estimated safe capacity: 42 RPS. Above this range the system may slow down, freeze, or return errors.",
		},
		{
			name: "breached_without_safe_rps",
			rep:  Audit360Report{LoadTestAvailable: true, BreakingPointReached: true, BreakingPointUsers: 90},
			want: "Breaking point reached around 90 users. Above this range the system may slow down, freeze, or return errors.",
		},
		{
			name: "no_breakpoint_safe_rps",
			rep:  Audit360Report{LoadTestAvailable: true, MaxSafeRPS: 41.6, MaxObservedRPS: 63.2},
			want: "Breaking point not reached within test limits. Estimated safe capacity: 42 RPS (observed peak 63 RPS).",
		},
		{
			name: "no_breakpoint_observed_only",
			rep:  Audit360Report{LoadTestAvailable: true, MaxObservedRPS: 63.2, MaxObservedUsers: 55, PeakP99MS: 300, PeakErrorRatePct: 0.5},
			want: "Breaking point not reached within test limits. Observed peak: 63 RPS at 55 users (p99 300 ms, errors 0.50%).",
		},
		{
			name: "available_but_no_numbers",
			rep:  Audit360Report{LoadTestAvailable: true},
			want: "Capacity summary unavailable.",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := buildCapacitySummary(tt.rep)
			if got != tt.want {
				t.Fatalf("buildCapacitySummary() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRun_PropagatesCapacitySummary(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	rep, err := Run(context.Background(), Options{
		TargetURL:   srv.URL,
		MaxDuration: 5 * time.Second,
		Mode:        ModePassive,
		Now:         time.Now,
	}, nil)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if rep == nil {
		t.Fatal("Run() returned nil report")
	}
	if strings.TrimSpace(rep.CapacitySummary) == "" {
		t.Fatal("Run() report CapacitySummary is empty; want propagated summary")
	}
	// Passive mode skips active load; summary should reflect that.
	if !rep.LoadTestSkipped {
		t.Fatalf("expected LoadTestSkipped=true in passive mode, got false")
	}
	want := "Capacity prediction/measurement not run (load stage skipped). Run a load test or full 360 audit to estimate safe RPS and freeze/overload point."
	if rep.CapacitySummary != want {
		t.Fatalf("Run() CapacitySummary = %q, want %q", rep.CapacitySummary, want)
	}
}
