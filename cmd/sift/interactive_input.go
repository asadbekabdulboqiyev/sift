package main

import (
	"bufio"
	"fmt"
	"strconv"
	"strings"
)

// interactive_input.go - free-form input helpers (multi-select, editing).

// ── Free-form input helpers (LOCAL PRIMARY) ───────────────────────────────

// readLine prompts the user and returns their trimmed input.
func readLine(r *bufio.Reader, prompt string) string {
	fmt.Printf("  %s: ", prompt)
	line, err := r.ReadString('\n')
	if err != nil && line == "" {
		return ""
	}
	return strings.TrimSpace(line)
}

func readInt(r *bufio.Reader, prompt string, def int) int {
	for {
		fmt.Printf("  %s [%d]: ", prompt, def)
		line, err := r.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			return def
		}
		if err == nil {
			n, e := strconv.Atoi(line)
			if e == nil {
				return n
			}
		}
		fmt.Println("    Invalid number, try again.")
	}
}

func banner() {
	fmt.Println("┌─────────────────────────────────────────────────────────┐")
	fmt.Println("│           Sift — Load Testing Suite           │")
	fmt.Printf("│                     version %-10s                │\n", buildVersion)
	fmt.Println("└─────────────────────────────────────────────────────────┘")
	fmt.Println()
	fmt.Println("WARNING: Only test systems you own or have explicit permission to test.")
	fmt.Println("         Unauthorized load testing is illegal (DDoS).")
}
