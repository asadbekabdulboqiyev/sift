package dashboard

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/ticketing"
)

func (s *Server) handleTicketsList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	store := ticketing.NewLocalStore(strings.TrimSpace(r.URL.Query().Get("store")))
	items, err := store.List(context.Background(), r.URL.Query().Get("status"), r.URL.Query().Get("severity"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]any{"tickets": items})
}

func (s *Server) handleTicketsShow(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		http.Error(w, "missing id", http.StatusBadRequest)
		return
	}
	store := ticketing.NewLocalStore(strings.TrimSpace(r.URL.Query().Get("store")))
	item, err := store.Get(context.Background(), id)
	if err != nil {
		if err == ticketing.ErrTicketNotFound {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, item)
}

type ticketsCreateReq struct {
	ReportPath  string          `json:"report_path"`
	Report      json.RawMessage `json:"report"`
	MinSeverity string          `json:"min_severity"`
	DryRun      bool            `json:"dry_run"`
	Store       string          `json:"store"`
}

func (s *Server) handleTicketsCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req ticketsCreateReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json body", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.MinSeverity) == "" {
		req.MinSeverity = "low"
	}
	if _, err := ticketing.ValidateSeverity(req.MinSeverity); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	store := ticketing.NewLocalStore(strings.TrimSpace(req.Store))
	var (
		res ticketing.ExportResult
		err error
	)
	switch {
	case len(strings.TrimSpace(string(req.Report))) > 0 && string(req.Report) != "null":
		res, err = exportTicketsFromBytes(store, req.Report, req.MinSeverity, req.DryRun)
	case strings.TrimSpace(req.ReportPath) != "":
		res, err = store.ExportFromReport(context.Background(), req.ReportPath, req.MinSeverity, req.DryRun)
	default:
		http.Error(w, "provide report_path or report", http.StatusBadRequest)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, res)
}

func exportTicketsFromBytes(store *ticketing.LocalStore, report []byte, minSeverity string, dryRun bool) (ticketing.ExportResult, error) {
	findings, err := ticketing.ParseFindingsFromReport(report)
	if err != nil {
		return ticketing.ExportResult{}, err
	}
	artifactSHA := ""
	if len(report) > 0 {
		sum := sha256.Sum256(report)
		artifactSHA = fmt.Sprintf("%x", sum[:])
	}
	min := 0
	if strings.TrimSpace(minSeverity) != "" {
		sev, err := ticketing.ValidateSeverity(minSeverity)
		if err != nil {
			return ticketing.ExportResult{}, err
		}
		min = ticketing.SeverityRank(sev)
	}
	res := ticketing.ExportResult{}
	now := time.Now().UTC()
	for _, f := range findings {
		if strings.TrimSpace(minSeverity) != "" {
			rank, known := ticketing.SeverityRankKnown(f.Severity)
			if known && rank < min {
				res.Skipped++
				continue
			}
		}
		if strings.TrimSpace(f.Title) == "" && strings.TrimSpace(f.RuleID) == "" && strings.TrimSpace(f.Description) == "" {
			res.Skipped++
			continue
		}
		if dryRun {
			issue := f.ToIssue("dashboard", "inline-report", artifactSHA, now)
			if issue.ID == "" {
				issue.ID = "(dry-run)"
			}
			res.DryRun = append(res.DryRun, issue)
			continue
		}
		t, created, err := store.CreateOrUpdateFromFinding(context.Background(), f, "dashboard", "inline-report", artifactSHA, now)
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

type ticketsStatusReq struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Store  string `json:"store"`
}

func (s *Server) handleTicketsStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req ticketsStatusReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json body", http.StatusBadRequest)
		return
	}
	st, err := ticketing.ParseIssueStatus(req.Status)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	store := ticketing.NewLocalStore(strings.TrimSpace(req.Store))
	item, err := store.UpdateStatus(context.Background(), req.ID, st)
	if err != nil {
		if err == ticketing.ErrTicketNotFound {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, item)
}
