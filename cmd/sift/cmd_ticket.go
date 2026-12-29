package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/ticketing"
)

func cmdTicket() {
	if len(os.Args) < 3 {
		usageTicket()
		exitProcess(2)
	}
	switch os.Args[2] {
	case "create", "export":
		cmdTicketCreate(os.Args[3:])
	case "list":
		cmdTicketList(os.Args[3:])
	case "show":
		cmdTicketShow(os.Args[3:])
	case "status":
		cmdTicketStatus(os.Args[3:])
	case "inspect":
		// Legacy auth grant/token inspection (deprecated name kept for compat).
		cmdTicketInspect(os.Args[3:])
	case "help", "-h", "--help":
		usageTicket()
	default:
		fmt.Fprintf(os.Stderr, "unknown ticket subcommand: %s\n", os.Args[2])
		usageTicket()
		exitProcess(2)
	}
}

func ticketStore(path string) *ticketing.LocalStore {
	return ticketing.NewLocalStore(path) // default ~/.sift/tickets.json when empty
}

func cmdTicketCreate(args []string) {
	fs := flag.NewFlagSet("ticket create", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fromReport := fs.String("from-report", "", "Path to scan/run JSON report")
	minSeverity := fs.String("min-severity", "low", "Minimum severity: info|low|medium|high|critical")
	storePath := fs.String("store", "", "Ticket store path (default ~/.sift/tickets.json)")
	dryRun := fs.Bool("dry-run", false, "Show what would be created without writing")
	jsonOut := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		exitProcess(2)
	}
	if strings.TrimSpace(*fromReport) == "" {
		fmt.Fprintln(os.Stderr, "missing --from-report <report.json>")
		exitProcess(2)
	}
	if _, err := ticketing.ValidateSeverity(*minSeverity); err != nil {
		fatal(err)
	}
	store := ticketStore(*storePath)
	res, err := store.ExportFromReport(context.Background(), *fromReport, *minSeverity, *dryRun)
	if err != nil {
		fatal(err)
	}
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return
	}
	if *dryRun {
		fmt.Printf("Dry run: %d ticket(s) would be created/processed (skipped by severity: %d)\n", len(res.DryRun), res.Skipped)
		for _, t := range res.DryRun {
			fmt.Printf("  - [%s] %s (%s) fingerprint=%s\n", strings.ToUpper(t.Severity), t.Title, t.Target, t.Fingerprint[:12])
		}
		return
	}
	fmt.Printf("Created: %d  Duplicates(seen again): %d  Skipped: %d\n", len(res.Created), len(res.Duplicates), res.Skipped)
	for _, t := range res.Created {
		fmt.Printf("  + %s [%s] %s\n", t.ID, strings.ToUpper(t.Severity), t.Title)
	}
	for _, t := range res.Duplicates {
		fmt.Printf("  = %s seen_count=%d [%s] %s\n", t.ID, t.SeenCount, strings.ToUpper(t.Severity), t.Title)
	}
}

func cmdTicketList(args []string) {
	fs := flag.NewFlagSet("ticket list", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	status := fs.String("status", "", "Filter by status")
	severity := fs.String("severity", "", "Filter by severity")
	storePath := fs.String("store", "", "Ticket store path (default ~/.sift/tickets.json)")
	jsonOut := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		exitProcess(2)
	}
	if strings.TrimSpace(*severity) != "" {
		if _, err := ticketing.ValidateSeverity(*severity); err != nil {
			fatal(err)
		}
	}
	items, err := ticketStore(*storePath).List(context.Background(), *status, *severity)
	if err != nil {
		fatal(err)
	}
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(items)
		return
	}
	if len(items) == 0 {
		fmt.Println("No tickets.")
		return
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSTATUS\tSEV\tSEEN\tTARGET\tTITLE")
	for _, t := range items {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\n", t.ID, t.Status, strings.ToUpper(t.Severity), t.SeenCount, truncateCLI(t.Target, 36), truncateCLI(t.Title, 60))
	}
	_ = tw.Flush()
}

func cmdTicketShow(args []string) {
	fs := flag.NewFlagSet("ticket show", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	storePath := fs.String("store", "", "Ticket store path (default ~/.sift/tickets.json)")
	jsonOut := fs.Bool("json", false, "JSON output")
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		args = append(args[1:], args[0])
	}
	if err := fs.Parse(args); err != nil {
		exitProcess(2)
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: sift ticket show <SFT-ID> [--store <path>]")
		exitProcess(2)
	}
	t, err := ticketStore(*storePath).Get(context.Background(), fs.Arg(0))
	if err != nil {
		fatal(err)
	}
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(t)
		return
	}
	fmt.Printf("ID:          %s\n", t.ID)
	fmt.Printf("Status:      %s\n", t.Status)
	fmt.Printf("Severity:    %s\n", t.Severity)
	fmt.Printf("Provider:    %s\n", t.Provider)
	fmt.Printf("Target:      %s\n", t.Target)
	fmt.Printf("Title:       %s\n", t.Title)
	fmt.Printf("Fingerprint: %s\n", t.Fingerprint)
	fmt.Printf("Seen count:  %d\n", t.SeenCount)
	fmt.Printf("Created:     %s\n", t.CreatedAt.Format(time.RFC3339))
	fmt.Printf("Updated:     %s\n", t.UpdatedAt.Format(time.RFC3339))
	if t.Description != "" {
		fmt.Printf("Description:\n%s\n", t.Description)
	}
	if t.Evidence.ReportPath != "" || t.Evidence.ArtifactSHA256 != "" || t.Evidence.Snippet != "" {
		fmt.Println("Evidence:")
		if t.Evidence.ReportPath != "" {
			fmt.Printf("  report: %s\n", t.Evidence.ReportPath)
		}
		if t.Evidence.ArtifactSHA256 != "" {
			fmt.Printf("  sha256: %s\n", t.Evidence.ArtifactSHA256)
		}
		if t.Evidence.Snippet != "" {
			fmt.Printf("  snippet: %s\n", t.Evidence.Snippet)
		}
	}
	if len(t.Audit) > 0 {
		fmt.Println("Audit:")
		for _, a := range t.Audit {
			fmt.Printf("  - %s %s %s\n", a.At.Format(time.RFC3339), a.Action, a.Details)
		}
	}
}

func cmdTicketStatus(args []string) {
	fs := flag.NewFlagSet("ticket status", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	set := fs.String("set", "", "New status: open|triaged|in_progress|resolved|closed|wontfix")
	storePath := fs.String("store", "", "Ticket store path (default ~/.sift/tickets.json)")
	jsonOut := fs.Bool("json", false, "JSON output")
	// allow: sift ticket status <id> --set <status>
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		args = append(args[1:], args[0])
	}
	if err := fs.Parse(args); err != nil {
		exitProcess(2)
	}
	if fs.NArg() < 1 || strings.TrimSpace(*set) == "" {
		fmt.Fprintln(os.Stderr, "usage: sift ticket status <SFT-ID> --set <status> [--store <path>]")
		exitProcess(2)
	}
	st, err := ticketing.ParseIssueStatus(*set)
	if err != nil {
		fatal(err)
	}
	t, err := ticketStore(*storePath).UpdateStatus(context.Background(), fs.Arg(0), st)
	if err != nil {
		fatal(err)
	}
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(t)
		return
	}
	fmt.Printf("%s -> %s\n", t.ID, t.Status)
}

func truncateCLI(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	if n <= 3 {
		return s[:n]
	}
	return s[:n-3] + "..."
}

func cmdTicketInspect(args []string) {
	fs := flag.NewFlagSet("ticket inspect", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	ticket := fs.String("ticket", strings.TrimSpace(os.Getenv("SIFT_TICKET")), "Authorization grant token (legacy)")
	jsonOut := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		exitProcess(2)
	}
	if strings.TrimSpace(*ticket) == "" {
		fmt.Fprintln(os.Stderr, "missing --ticket (or SIFT_TICKET)")
		exitProcess(2)
	}
	ins, err := authz.InspectTicket(*ticket, time.Now().UTC())
	if err != nil {
		fmt.Fprintln(os.Stderr, "invalid authorization grant:", err)
		exitProcess(2)
	}
	machineStatus := "not-required"
	if strings.TrimSpace(ins.Claims.MachineID) != "" {
		if ins.MachineMatch {
			machineStatus = "match"
		} else {
			machineStatus = "MISMATCH"
		}
	}
	if *jsonOut {
		out := map[string]any{
			"id":              ins.Claims.ID,
			"target":          ins.Claims.Target,
			"client":          ins.Claims.Client,
			"issued_at":       ins.Claims.IssuedAt,
			"expires_at":      ins.Claims.ExpiresAt,
			"max_uses":        ins.Claims.MaxUses,
			"local_uses":      ins.Uses,
			"local_remaining": ins.Remaining,
			"expired":         ins.Expired,
			"machine_id":      ins.Claims.MachineID,
			"machine_match":   ins.MachineMatch,
			"machine_current": ins.MachineCurrent,
			"machine_status":  machineStatus,
			"signature_valid": ins.SignatureValid,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return
	}
	fmt.Println("Authorization grant (verified signature, no use consumed)")
	fmt.Printf("  id:              %s\n", ins.Claims.ID)
	fmt.Printf("  target:          %s\n", ins.Claims.Target)
	fmt.Printf("  client:          %s\n", ins.Claims.Client)
	fmt.Printf("  expires_at:      %s (%d)\n", time.Unix(ins.Claims.ExpiresAt, 0).UTC().Format(time.RFC3339), ins.Claims.ExpiresAt)
	fmt.Printf("  expired:         %v\n", ins.Expired)
	fmt.Printf("  max_uses:        %d\n", ins.Claims.MaxUses)
	fmt.Printf("  local_uses:      %d\n", ins.Uses)
	fmt.Printf("  local_remaining: %d/%d\n", ins.Remaining, ins.Claims.MaxUses)
	if strings.TrimSpace(ins.Claims.MachineID) == "" {
		fmt.Println("  machine_id:      (not required)")
	} else {
		fmt.Printf("  machine_id:      %s\n", ins.Claims.MachineID)
		fmt.Printf("  machine_current: %s\n", ins.MachineCurrent)
		fmt.Printf("  machine_status:  %s\n", machineStatus)
	}
}

func usageTicket() {
	fmt.Fprint(os.Stderr, `usage: sift ticket <command> [flags]

Issue ticket commands (local, zero-CGO):
  create    Create issue tickets from a report JSON (--from-report)
  list      List issue tickets
  show      Show one issue ticket
  status    Update issue ticket status

Legacy (deprecated name):
  inspect   Inspect an authorization grant token (legacy)

Examples:
  sift ticket create --from-report scan.json --min-severity high
  sift ticket create --from-report scan.json --dry-run --store .sift/tickets.json
  sift ticket list --store .sift/tickets.json
  sift ticket show SFT-2026-000001
  sift ticket status SFT-2026-000001 --set in_progress
`)
}
