package main

// cmd_license.go - `Sift license status|activate|verify`
//
// The license is verified entirely offline (internal/license): the signature
// is checked against a pinned vendor key and the signed validity window. No
// command here opens a network connection.

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/license"
)

func cmdLicense() {
	args := os.Args[2:]
	sub := "status"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		args = args[1:]
	}
	asJSON := false
	for _, a := range args {
		switch a {
		case "--json", "-json":
			asJSON = true
		case "-h", "--help", "help":
			printLicenseUsage()
			return
		}
	}
	now := time.Now().UTC()

	switch sub {
	case "status":
		st, err := license.StatusNow(now)
		if err != nil {
			fatal(fmt.Errorf("license status: %w", err))
		}
		if asJSON {
			emitLicenseJSON(st)
		} else {
			printLicenseStatus(st)
		}
		// Community (no license) is not an error; a present-but-invalid
		// license is, so a deployment notices a broken file.
		if st.Present && !st.Valid {
			exitProcess(1)
		}
	case "verify":
		if len(args) == 0 {
			fatal(fmt.Errorf("license verify: <path> is required"))
		}
		raw, err := os.ReadFile(args[0]) // #nosec G304,G703 -- the operator names the license file
		if err != nil {
			fatal(fmt.Errorf("license verify: %w", err))
		}
		trusted, err := license.TrustedKeys()
		if err != nil {
			fatal(fmt.Errorf("license verify: %w", err))
		}
		st := license.Check(raw, trusted, now)
		st.Source = args[0]
		if asJSON {
			emitLicenseJSON(st)
		} else {
			printLicenseStatus(st)
		}
		if !st.Valid {
			exitProcess(1)
		}
	case "activate":
		if len(args) == 0 {
			fatal(fmt.Errorf("license activate: <path> is required"))
		}
		trusted, err := license.TrustedKeys()
		if err != nil {
			fatal(fmt.Errorf("license activate: %w", err))
		}
		dst, err := license.Activate(args[0], trusted, license.DefaultDir(), now)
		if err != nil {
			fatal(fmt.Errorf("license activate: %w", err))
		}
		fmt.Printf("Enterprise license activated: %s\n", dst)
		if st, err := license.StatusNow(now); err == nil {
			printLicenseStatus(st)
		}
	default:
		printLicenseUsage()
		fatal(fmt.Errorf("license: unknown subcommand %q", sub))
	}
}

func emitLicenseJSON(st license.Status) {
	out, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		fatal(err)
	}
	fmt.Println(string(out))
}

func printLicenseStatus(st license.Status) {
	switch {
	case !st.Present:
		fmt.Println("License: Community edition (no sift.lic)")
		fmt.Println("  Core load testing, scanning and certificates are available.")
		fmt.Printf("  Enterprise features need a license: Sift license activate <sift.lic>\n")
	case st.Valid:
		fmt.Printf("License: Enterprise (%s) · %s\n", st.Plan, st.Tenant)
		fmt.Printf("  id:       %s\n", st.LicenseID)
		fmt.Printf("  expires:  %s (%d day(s) left)\n", st.NotAfter, st.DaysLeft)
		fmt.Printf("  features: %s\n", strings.Join(st.Features, ", "))
		if st.Source != "" {
			fmt.Printf("  source:   %s\n", st.Source)
		}
	default:
		fmt.Printf("License: INVALID · %s\n", st.Reason)
		fmt.Println("  Enterprise features stay locked until a valid license is activated.")
	}
}

func printLicenseUsage() {
	fmt.Fprintln(os.Stderr, `Usage: Sift license <status|activate|verify> [flags]

  Sift license status              show the active license and its features
  Sift license status --json       machine-readable status
  Sift license verify <file>       check one sift.lic without activating it
  Sift license activate <file>     copy a verified license to $SIFT_HOME/license/sift.lic

  Verification is offline: the Ed25519 signature is checked against the pinned
  vendor key (SIFT_LICENSE_PUBKEY or $SIFT_HOME/license/trusted-keys.json) and
  the signed validity window. No network call is made.

  Enterprise features: iso8583, shield, quorum, cbu-uz, sso, translog.`)
}
