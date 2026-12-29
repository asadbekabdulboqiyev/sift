//go:build integration

package main

import (
	"net/url"
	"testing"
	"time"
)

// authorizeLoopbackTarget records a real, narrow approval for the ephemeral
// loopback listener used by an in-process E2E test. It goes through the same
// `authorize add` entry point an operator uses, so the load-test gate finds a
// policy entry with an approver and an authorization in the throwaway SIFT_HOME.
//
// This deliberately does NOT set allow_private, disable the gate, or change
// default policy: the approval only covers this test's host and expires.
func authorizeLoopbackTarget(t *testing.T, target string) {
	t.Helper()

	u, err := url.Parse(target)
	if err != nil {
		t.Fatalf("parse target %q: %v", target, err)
	}
	host := u.Hostname()
	if host == "" {
		t.Fatalf("target %q has no host", target)
	}

	policyPath := defaultPolicyPath()
	until := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	res := runCommandFn(t, func() { cmdAuthorize() }, "authorize", "add",
		"--pattern", host,
		"--approver", "qa-integration@techcorp",
		"--ref", "QA-E2E-LOOPBACK",
		"--reason", "in-process E2E load test against ephemeral loopback listener",
		"--until", until,
		"--policy", policyPath,
	)
	if res.code != 0 {
		t.Fatalf("authorize add for %s failed: exit = %d, want 0 (stderr: %s)", host, res.code, res.stderr)
	}
}
