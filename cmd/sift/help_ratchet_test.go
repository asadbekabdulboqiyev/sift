package main

// help_ratchet_test.go - the command registry and the dispatch must agree, and
// every command the CLI advertises must answer --help with exit 0 and some
// text. A command that is listed but whose help crashes or exits non-zero is a
// broken front door; a command that dispatches but is not listed is invisible
// to suggestions.

import (
	"os"
	"regexp"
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

// TestKnownCommandsMatchesDispatch closes the other direction of the ratchet
// above: a command the switch dispatches but knownCommands does not list is
// accepted but never suggested or shown in the unknown-command listing. The
// source is read directly because the switch is the only dispatch table.
func TestKnownCommandsMatchesDispatch(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("read main.go: %v", err)
	}
	known := make(map[string]bool, len(knownCommands))
	for _, c := range knownCommands {
		known[c] = true
	}
	caseRE := regexp.MustCompile(`(?m)^\s*case ((?:"[^"]+"(?:, )?)+):`)
	tokRE := regexp.MustCompile(`"([^"]+)"`)
	checked := 0
	for _, m := range caseRE.FindAllStringSubmatch(string(src), -1) {
		for _, tok := range tokRE.FindAllStringSubmatch(m[1], -1) {
			name := tok[1]
			if strings.HasPrefix(name, "-") {
				continue // flag spellings (-h/--help/-v/--version)
			}
			checked++
			if !known[name] {
				t.Errorf("main.go dispatches %q but knownCommands does not list it", name)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no case clauses found; the check would be vacuous")
	}
	// A group forwards to commands that must exist too.
	for group, g := range commandGroups {
		for _, c := range g.commands {
			if !known[c] {
				t.Errorf("command group %q forwards to unknown command %q", group, c)
			}
		}
	}
}
