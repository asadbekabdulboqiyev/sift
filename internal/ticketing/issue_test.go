package ticketing

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFingerprintDeterministicAndDedupeSeenCount(t *testing.T) {
	store := NewLocalStore(filepath.Join(t.TempDir(), "tickets.json"))
	f := FindingForTicket{FindingID: "F1", RuleID: "PSV-HDR-001", Title: "Missing CSP", Severity: "high", Target: "https://Example.com/", Endpoint: "/login", Parameter: "", Category: "headers"}
	now := time.Now()
	t1, created, err := store.CreateOrUpdateFromFinding(context.Background(), f, "scan", "report.json", "abc123", now)
	if err != nil {
		t.Fatal(err)
	}
	if !created || t1.SeenCount != 1 {
		t.Fatalf("first create = %+v created=%v", t1, created)
	}
	t2, created2, err := store.CreateOrUpdateFromFinding(context.Background(), f, "scan", "report.json", "abc123", now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if created2 || t2.SeenCount != 2 {
		t.Fatalf("second should dedupe: %+v created=%v", t2, created2)
	}
	if t2.ID != t1.ID {
		t.Fatalf("id changed: %s vs %s", t1.ID, t2.ID)
	}
	if len(t2.Audit) < 2 || t2.Audit[len(t2.Audit)-1].Action != "seen_again" {
		t.Fatalf("missing seen_again audit: %+v", t2.Audit)
	}
}

func TestRedactSensitive(t *testing.T) {
	in := "Authorization: Bearer secret-token\nCookie: a=b\nX-Api-Key: abc123\npassword=hunter2"
	out := RedactSensitive(in)
	for _, bad := range []string{"secret-token", "a=b", "abc123", "hunter2"} {
		if strings.Contains(strings.ToLower(out), strings.ToLower(bad)) {
			t.Fatalf("redaction leaked %q: %s", bad, out)
		}
	}
	if !strings.Contains(out, "[redacted]") {
		t.Fatalf("no redaction marker: %s", out)
	}
}

func TestStatusTransitionAndList(t *testing.T) {
	store := NewLocalStore(filepath.Join(t.TempDir(), "tickets.json"))
	f := FindingForTicket{RuleID: "R1", Title: "X", Severity: "medium", Target: "https://x.test"}
	t1, _, err := store.CreateOrUpdateFromFinding(context.Background(), f, "scan", "r.json", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	got, err := store.UpdateStatus(context.Background(), t1.ID, StatusInProgress)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusInProgress {
		t.Fatalf("status=%s", got.Status)
	}
	items, err := store.List(context.Background(), "in_progress", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].ID != t1.ID {
		t.Fatalf("list=%+v", items)
	}
}

func TestExportFromReportDryRun(t *testing.T) {
	dir := t.TempDir()
	report := filepath.Join(dir, "report.json")
	err := os.WriteFile(report, []byte(`{"target":"https://example.com","findings":[{"id":"A","title":"Missing HSTS","severity":"high","endpoint":"/","category":"headers"}]}`), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	store := NewLocalStore(filepath.Join(dir, "tickets.json"))
	res, err := store.ExportFromReport(context.Background(), report, "low", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.DryRun) != 1 || len(res.Created) != 0 || len(res.Duplicates) != 0 {
		t.Fatalf("unexpected result: %+v", res)
	}
	// file should not be created
	if _, err := os.Stat(filepath.Join(dir, "tickets.json")); !os.IsNotExist(err) {
		t.Fatalf("dry-run should not persist store, stat err=%v", err)
	}
}

func TestExportFromReportRejectsInvalidSeverity(t *testing.T) {
	dir := t.TempDir()
	report := filepath.Join(dir, "report.json")
	if err := os.WriteFile(report, []byte(`{"findings":[{"id":"A","title":"X","severity":"high"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	store := NewLocalStore(filepath.Join(dir, "tickets.json"))
	_, err := store.ExportFromReport(context.Background(), report, "hgh", true)
	if err == nil || !strings.Contains(err.Error(), "invalid severity") {
		t.Fatalf("expected invalid severity error, got %v", err)
	}
}

func TestParseFindingsFromReportRejectsUnknownShape(t *testing.T) {
	_, err := ParseFindingsFromReport([]byte(`{"foo":"bar"}`))
	if err == nil || !strings.Contains(err.Error(), "unrecognized report format") {
		t.Fatalf("expected unrecognized report format, got %v", err)
	}
}
