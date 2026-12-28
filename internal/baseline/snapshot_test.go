package baseline

import (
	"encoding/hex"
	"reflect"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/report"
)

// The fixture is tracked in testdata/ so clean CI checkouts do not depend on
// a locally generated report under reports/ (which is gitignored).
const fixtureReportPath = "../../testdata/quick-test.json"

func loadFixture(t *testing.T) *report.Report {
	t.Helper()
	r, err := report.LoadReport(fixtureReportPath)
	if err != nil {
		t.Fatalf("LoadReport(%s): %v", fixtureReportPath, err)
	}
	return r
}

func TestFromReportDeterministic(t *testing.T) {
	r := loadFixture(t)
	first := FromReport(r)
	second := FromReport(r)

	if !reflect.DeepEqual(first, second) {
		t.Fatalf("FromReport is not deterministic:\nfirst:  %+v\nsecond: %+v", first, second)
	}
	digest, err := hex.DecodeString(first.ReportDigest)
	if err != nil || len(digest) != sha256Size {
		t.Fatalf("ReportDigest = %q, want %d-byte hex: err=%v", first.ReportDigest, sha256Size, err)
	}

	if first.Name != r.Name || first.BaseURL != r.BaseURL || first.LoadProfile != r.LoadProfile {
		t.Errorf("identity fields do not match report: %+v", first)
	}
	if first.TotalRequests != r.TotalRequests || first.TotalErrors != r.TotalErrors ||
		first.ErrorRatePct != r.ErrorRatePct || first.RPS != r.RPS {
		t.Errorf("counter fields do not match report: %+v", first)
	}
	if first.P50 != r.Overall.P50 || first.P95 != r.Overall.P95 ||
		first.P99 != r.Overall.P99 || first.Avg != r.Overall.Avg {
		t.Errorf("latency fields do not match report: %+v", first)
	}
	if !first.CreatedAt.Equal(r.StartedAt) {
		t.Errorf("CreatedAt = %v, want %v", first.CreatedAt, r.StartedAt)
	}
	if first.SecurityFindings != 0 || first.SecurityAvailable {
		t.Errorf("security fields = (%d, %v), want (0, false)", first.SecurityFindings, first.SecurityAvailable)
	}
}

func TestFromReportDigestChangesWithData(t *testing.T) {
	r := loadFixture(t)
	before := FromReport(r).ReportDigest
	r.TotalRequests++
	after := FromReport(r).ReportDigest
	if before == after {
		t.Error("digest did not change when the report changed")
	}
}

func TestFromReportNilAndZeroTime(t *testing.T) {
	if got := FromReport(nil); got.ReportDigest != "" {
		t.Errorf("FromReport(nil).ReportDigest = %q, want empty", got.ReportDigest)
	}
	r := &report.Report{Name: "no-timestamps", EndedAt: time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)}
	got := FromReport(r)
	if !got.CreatedAt.Equal(r.EndedAt) {
		t.Errorf("CreatedAt = %v, want EndedAt %v", got.CreatedAt, r.EndedAt)
	}
}

func TestShortDigest(t *testing.T) {
	if got := ShortDigest("0123456789abcdef0123456789abcdef"); got != "0123456789ab" {
		t.Errorf("ShortDigest = %q", got)
	}
	if got := ShortDigest("abc"); got != "abc" {
		t.Errorf("ShortDigest(short) = %q", got)
	}
}
