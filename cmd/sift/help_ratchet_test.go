package main

// help_ratchet_test.go - every command the CLI advertises must answer --help
// with exit 0 and some text. A command that is listed but whose help crashes
// or exits non-zero is a broken front door.

import (
	"strings"
	"testing"
)

func TestEveryKnownCommandHasHelp(t *testing.T) {
	scanCLIHome(t)
	for _, cmd := range knownCommands {
		switch cmd {
		case "help", "version":
			continue // handled by main() itself
		}
		if _, isGroup := commandGroups[cmd]; isGroup {
			continue // alias groups forward to the commands tested directly
		}
		cmd := cmd
		t.Run(cmd, func(t *testing.T) {
			res := runCLIInProcess(t, cmd, "--help")
			if res.code != 0 {
				t.Fatalf("%s --help exit = %d, want 0 (stderr: %.300s)", cmd, res.code, res.stderr)
			}
			if strings.TrimSpace(res.stdout+res.stderr) == "" {
				t.Fatalf("%s --help printed nothing", cmd)
			}
		})
	}
}
