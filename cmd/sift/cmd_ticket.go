package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
)

func cmdTicket() {
	if len(os.Args) < 3 {
		usageTicket()
		exitProcess(2)
	}
	switch os.Args[2] {
	case "inspect":
		cmdTicketInspect(os.Args[3:])
	case "help", "-h", "--help":
		usageTicket()
	default:
		fmt.Fprintf(os.Stderr, "unknown ticket subcommand: %s\n", os.Args[2])
		usageTicket()
		exitProcess(2)
	}
}

func cmdTicketInspect(args []string) {
	fs := flag.NewFlagSet("ticket inspect", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	ticket := fs.String("ticket", strings.TrimSpace(os.Getenv("SIFT_TICKET")), "SIFT-TKT.v1 ticket (or env SIFT_TICKET)")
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
		fmt.Fprintln(os.Stderr, "invalid ticket:", err)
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
			"id":               ins.Claims.ID,
			"target":           ins.Claims.Target,
			"client":           ins.Claims.Client,
			"issued_at":        ins.Claims.IssuedAt,
			"expires_at":       ins.Claims.ExpiresAt,
			"max_uses":         ins.Claims.MaxUses,
			"local_uses":       ins.Uses,
			"local_remaining":  ins.Remaining,
			"expired":          ins.Expired,
			"machine_id":       ins.Claims.MachineID,
			"machine_match":    ins.MachineMatch,
			"machine_current":  ins.MachineCurrent,
			"machine_status":   machineStatus,
			"signature_valid":  ins.SignatureValid,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return
	}
	fmt.Println("Ticket (verified signature, no use consumed)")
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
	fmt.Fprint(os.Stderr, `usage: sift ticket <inspect> [flags]

Commands:
  inspect   Verify/decrypt a SIFT-TKT.v1 ticket and show local remaining uses (no use consumed)

Examples:
  sift ticket inspect --ticket SIFT-TKT.v1...
  SIFT_TICKET=SIFT-TKT.v1... sift ticket inspect --json
`)
}
