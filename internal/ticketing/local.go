package ticketing

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type LocalStore struct {
	Path string
	mu   sync.Mutex
}

func NewLocalStore(path string) *LocalStore {
	if strings.TrimSpace(path) == "" {
		path = defaultStorePath()
	}
	return &LocalStore{Path: path}
}

type localFile struct {
	Tickets []IssueTicket `json:"tickets"`
}

func (s *LocalStore) lock() (func(), error) {
	lockPath := s.Path + ".lock"
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o755); err != nil {
		return nil, err
	}
	for i := 0; i < 100; i++ {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = f.WriteString(fmt.Sprintf("%d\n", os.Getpid()))
			_ = f.Close()
			return func() { _ = os.Remove(lockPath) }, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		// stale lock cleanup
		if st, statErr := os.Stat(lockPath); statErr == nil && time.Since(st.ModTime()) > 10*time.Second {
			_ = os.Remove(lockPath)
			continue
		}
		time.Sleep(20 * time.Millisecond)
	}
	return nil, fmt.Errorf("ticketing: could not acquire lock %s", lockPath)
}

func (s *LocalStore) load() (localFile, error) {
	b, err := os.ReadFile(s.Path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return localFile{}, nil
		}
		return localFile{}, err
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return localFile{}, nil
	}
	var lf localFile
	if err := json.Unmarshal(b, &lf); err != nil {
		return localFile{}, fmt.Errorf("ticketing: read %s: %w", s.Path, err)
	}
	return lf, nil
}

func (s *LocalStore) save(lf localFile) error {
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(lf, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	tmp := s.Path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.Path)
}

func (s *LocalStore) nextID(lf localFile, now time.Time) string {
	year := now.UTC().Year()
	maxN := 0
	prefix := fmt.Sprintf("SFT-%d-", year)
	for _, t := range lf.Tickets {
		if !strings.HasPrefix(t.ID, prefix) {
			continue
		}
		var n int
		if _, err := fmt.Sscanf(t.ID, "SFT-%d-%d", &year, &n); err == nil {
			if n > maxN {
				maxN = n
			}
		}
	}
	return fmt.Sprintf("SFT-%d-%06d", year, maxN+1)
}

func severityRankValue(s string) int { return severityRank(s) } // reuse existing

func (s *LocalStore) CreateOrUpdateFromFinding(ctx context.Context, f FindingForTicket, source, reportPath, artifactSHA string, now time.Time) (IssueTicket, bool, error) {
	_ = ctx
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.lock()
	if err != nil {
		return IssueTicket{}, false, err
	}
	defer unlock()

	lf, err := s.load()
	if err != nil {
		return IssueTicket{}, false, err
	}
	fp := f.Fingerprint()
	for i := range lf.Tickets {
		t := lf.Tickets[i]
		if t.Fingerprint != fp {
			continue
		}
		t.SeenCount++
		t.UpdatedAt = now.UTC()
		if f.FindingID != "" && !containsString(t.FindingIDs, f.FindingID) {
			t.FindingIDs = append(t.FindingIDs, f.FindingID)
		}
		if reportPath != "" {
			t.Evidence.ReportPath = reportPath
		}
		if artifactSHA != "" {
			t.Evidence.ArtifactSHA256 = artifactSHA
		}
		// keep evidence redacted
		t.Evidence.Snippet = RedactSensitive(t.Evidence.Snippet)
		t.Audit = append(t.Audit, AuditEntry{At: now.UTC(), Action: "seen_again", Details: "same fingerprint exported again"})
		lf.Tickets[i] = t
		if err := s.save(lf); err != nil {
			return IssueTicket{}, false, err
		}
		return t, false, nil
	}
	issue := f.ToIssue(source, reportPath, artifactSHA, now)
	issue.ID = s.nextID(lf, now)
	issue.Provider = "local"
	lf.Tickets = append(lf.Tickets, issue)
	if err := s.save(lf); err != nil {
		return IssueTicket{}, false, err
	}
	return issue, true, nil
}

func (s *LocalStore) List(_ context.Context, status, severity string) ([]IssueTicket, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	lf, err := s.load()
	if err != nil {
		return nil, err
	}
	out := make([]IssueTicket, 0, len(lf.Tickets))
	for _, t := range lf.Tickets {
		if status != "" && string(t.Status) != strings.ToLower(strings.TrimSpace(status)) {
			continue
		}
		if severity != "" && severityClass(t.Severity) != severityClass(severity) {
			continue
		}
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].UpdatedAt.Equal(out[j].UpdatedAt) {
			return out[i].ID > out[j].ID
		}
		return out[i].UpdatedAt.After(out[j].UpdatedAt)
	})
	return out, nil
}

func (s *LocalStore) Get(_ context.Context, id string) (IssueTicket, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.lock()
	if err != nil {
		return IssueTicket{}, err
	}
	defer unlock()
	lf, err := s.load()
	if err != nil {
		return IssueTicket{}, err
	}
	for _, t := range lf.Tickets {
		if strings.EqualFold(t.ID, strings.TrimSpace(id)) {
			return t, nil
		}
	}
	return IssueTicket{}, ErrTicketNotFound
}

func (s *LocalStore) UpdateStatus(_ context.Context, id string, status IssueStatus) (IssueTicket, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.lock()
	if err != nil {
		return IssueTicket{}, err
	}
	defer unlock()
	lf, err := s.load()
	if err != nil {
		return IssueTicket{}, err
	}
	for i := range lf.Tickets {
		if !strings.EqualFold(lf.Tickets[i].ID, strings.TrimSpace(id)) {
			continue
		}
		lf.Tickets[i].Status = status
		lf.Tickets[i].UpdatedAt = time.Now().UTC()
		lf.Tickets[i].Audit = append(lf.Tickets[i].Audit, AuditEntry{At: lf.Tickets[i].UpdatedAt, Action: "status_changed", Details: string(status)})
		if err := s.save(lf); err != nil {
			return IssueTicket{}, err
		}
		return lf.Tickets[i], nil
	}
	return IssueTicket{}, ErrTicketNotFound
}

type ExportResult struct {
	Created    []IssueTicket `json:"created"`
	Duplicates []IssueTicket `json:"duplicates"`
	Skipped    int           `json:"skipped"`
	DryRun     []IssueTicket `json:"dry_run,omitempty"`
}

func (s *LocalStore) ExportFromReport(ctx context.Context, reportPath string, minSeverity string, dryRun bool) (ExportResult, error) {
	b, err := os.ReadFile(reportPath)
	if err != nil {
		return ExportResult{}, err
	}
	artifact := sha256.Sum256(b)
	artifactSHA := fmt.Sprintf("%x", artifact[:])
	findings, err := ParseFindingsFromReport(b)
	if err != nil {
		return ExportResult{}, err
	}
	min := 0
	if strings.TrimSpace(minSeverity) != "" {
		sev, err := ValidateSeverity(minSeverity)
		if err != nil {
			return ExportResult{}, err
		}
		min = severityRankValue(sev)
	}
	res := ExportResult{}
	now := time.Now().UTC()
	for _, f := range findings {
		if strings.TrimSpace(minSeverity) != "" {
			rank, known := SeverityRankKnown(f.Severity)
			if known && rank < min {
				res.Skipped++
				continue
			}
			// unknown severity: keep (do not silently drop)
		}
		if strings.TrimSpace(f.Title) == "" && strings.TrimSpace(f.RuleID) == "" && strings.TrimSpace(f.Description) == "" {
			res.Skipped++
			continue
		}
		if dryRun {
			issue := f.ToIssue("report", reportPath, artifactSHA, now)
			if issue.ID == "" {
				issue.ID = "(dry-run)"
			}
			res.DryRun = append(res.DryRun, issue)
			continue
		}
		t, created, err := s.CreateOrUpdateFromFinding(ctx, f, "report", reportPath, artifactSHA, now)
		if err != nil {
			return res, err
		}
		if created {
			res.Created = append(res.Created, t)
		} else {
			res.Duplicates = append(res.Duplicates, t)
		}
	}
	return res, nil
}

func containsString(arr []string, v string) bool {
	for _, x := range arr {
		if x == v {
			return true
		}
	}
	return false
}
