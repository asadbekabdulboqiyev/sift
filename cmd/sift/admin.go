package main

import (
	"fmt"
	"os"
)

func cmdAdmin() {
	// Allow --help to exit 0 for help ratchet; actual command is removed.
	for _, a := range os.Args[2:] {
		if a == "--help" || a == "-h" || a == "help" {
			_, _ = fmt.Fprintln(os.Stdout, "admin command removed: Multi-user RBAC, OIDC/SSO, M-of-N Quorum, and Enterprise Admin Governance are exclusive to AEGIS-CORE Enterprise.")
			return
		}
	}
	fmt.Fprintln(os.Stderr, "admin command removed: Multi-user RBAC, OIDC/SSO, M-of-N Quorum, and Enterprise Admin Governance are exclusive to AEGIS-CORE Enterprise.")
	exitProcess(2)
}
