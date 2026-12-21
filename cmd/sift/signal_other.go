//go:build !unix

package main

import "os"

// emergencyStopSignals is empty on platforms without SIGUSR1 (Windows): the
// interrupt context, Ctrl+C and the dashboard's emergency-stop API remain the
// ways to stop a run.
func emergencyStopSignals() []os.Signal { return nil }
