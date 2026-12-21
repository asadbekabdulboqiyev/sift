package main

// enterprise.go - the Enterprise feature gate.
//
// One helper, one policy: a command declared Enterprise runs only when an
// active license unlocks its feature. The license check is offline and the
// refusal is explicit (feature, reason, how to fix), never a silent no-op.

import (
	"fmt"
	"os"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/license"
)

// wantsHelp reports whether the operator asked for help: the gate must never
// hide a command's usage text behind a license.
func wantsHelp(args []string) bool {
	for _, a := range args {
		if a == "-h" || a == "--help" {
			return true
		}
	}
	return false
}

// requireEnterprise runs fn when the feature is licensed, and exits with a
// clear message otherwise.
func requireEnterprise(feature license.Feature, fn func()) {
	if wantsHelp(os.Args[2:]) {
		fn()
		return
	}
	st, err := license.StatusNow(time.Now().UTC())
	if err != nil {
		fmt.Fprintf(os.Stderr, "license: %v\n", err)
		exitProcess(1)
	}
	if st.Valid && st.Enabled(feature) {
		fn()
		return
	}
	reason := "no Enterprise license is active"
	if st.Reason != "" {
		reason = st.Reason
	}
	fmt.Fprintf(os.Stderr, `%q is an Enterprise feature and is not unlocked: %s

  Community edition keeps the core load-testing, scanning and certificate toolchain.
  Activate a license:  Sift license activate <sift.lic>
  Check the status:    Sift license status

`, feature, reason)
	exitProcess(1)
}
