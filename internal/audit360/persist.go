package audit360

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Job history persistence.
//
// A finished 360 degree audit is evidence: its sealed report is what an
// operator downloads and what a verifier checks. Keeping it only in memory
// meant a dashboard restart erased the whole run history. Each terminal job is
// therefore written as one JSON file under the store directory, and the newest
// maxStoredJobs are loaded back on startup.
//
// Only terminal states are stored. A job caught in "running" when the process
// died cannot be resumed (its goroutines and target connections are gone), so
// it is restored as failed with an explicit reason instead of pretending to
// keep running.

// maxStoredJobs bounds the history on disk; the same cap is applied on load.
const maxStoredJobs = 20

// jobFileName is the on-disk name of one job: the job id is generated from a
// fixed alphabet, but it is sanitized anyway because it becomes a path.
func jobFileName(id string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			return r
		}
		return '-'
	}, id) + ".json"
}

// saveJobStatus writes one status atomically (temp file + rename) with 0600.
func saveJobStatus(dir string, st *JobStatus) error {
	if dir == "" || st == nil || strings.TrimSpace(st.JobID) == "" {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	final := filepath.Join(dir, jobFileName(st.JobID))
	tmp, err := os.CreateTemp(dir, ".job-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, final)
}

// loadJobStatuses reads the stored history, newest first, and returns at most
// max entries. A corrupt or unreadable file is skipped: one bad file must not
// take down the dashboard's whole history.
func loadJobStatuses(dir string, max int) []*JobStatus {
	if dir == "" {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []*JobStatus
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, ent.Name())) //nolint:gosec // G304: name comes from os.ReadDir of the trusted history dir
		if err != nil {
			continue
		}
		var st JobStatus
		if err := json.Unmarshal(b, &st); err != nil || strings.TrimSpace(st.JobID) == "" {
			continue
		}
		cp := st
		out = append(out, &cp)
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].StartedAt.After(out[j].StartedAt)
	})
	if max > 0 && len(out) > max {
		out = out[:max]
	}
	return out
}

// removeStoredJob deletes one job's file. A missing file is not an error: the
// in-memory eviction must not depend on a successful unlink.
func removeStoredJob(dir, id string) {
	if dir == "" {
		return
	}
	_ = os.Remove(filepath.Join(dir, jobFileName(id)))
}

// restoreState turns a stored status into a displayable one: a job that was
// running when the process died is reported as failed, and a queued one never
// started.
func restoreState(st *JobStatus) {
	switch st.State {
	case "running", "queued":
		st.State = "failed"
		st.Error = "dashboard restarted while the audit was running; start it again"
		st.FinishedAt = time.Now()
		st.UpdatedAt = st.FinishedAt
		st.CurrentStage = ""
	}
}

// SetStoreDir points the manager's history at dir and loads what is there.
// An empty dir disables persistence. The error is returned so the caller can
// log a real storage problem instead of silently losing history.
func (m *Manager) SetStoreDir(dir string) error {
	if dir == "" {
		m.storeMu.Lock()
		m.storeDir = ""
		m.storeMu.Unlock()
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("audit360: create history dir: %w", err)
	}
	loaded := loadJobStatuses(dir, maxStoredJobs)
	m.mu.Lock()
	for _, st := range loaded {
		if _, exists := m.jobs[st.JobID]; exists {
			continue
		}
		restoreState(st)
		j := &job{subs: map[chan Event]struct{}{}}
		j.status = *st
		j.report = st.Report
		m.jobs[st.JobID] = j
	}
	m.mu.Unlock()
	m.storeMu.Lock()
	m.storeDir = dir
	m.storeMu.Unlock()
	return nil
}

// persist writes a terminal job to the store, if one is configured.
func (m *Manager) persist(st *JobStatus) {
	m.storeMu.Lock()
	dir := m.storeDir
	m.storeMu.Unlock()
	if dir == "" || st == nil {
		return
	}
	// An evicted job was deleted on purpose (its run may still be unwinding);
	// writing it back would resurrect it on the next restart. The check and
	// the save must be atomic w.r.t. eviction (which takes m.mu.Lock to
	// unregister, then forget() deletes the file): holding RLock across
	// both means either persist lands first and eviction's forget() then
	// deletes the file, or eviction unregisters first and persist sees
	// it gone. The old check-then-save window let a finishing run rewrite
	// an evicted job's file after forget() had removed it.
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, registered := m.jobs[st.JobID]; !registered {
		return
	}
	_ = saveJobStatus(dir, st)
}

// forget removes an evicted job from the store.
func (m *Manager) forget(id string) {
	m.storeMu.Lock()
	dir := m.storeDir
	m.storeMu.Unlock()
	removeStoredJob(dir, id)
}
