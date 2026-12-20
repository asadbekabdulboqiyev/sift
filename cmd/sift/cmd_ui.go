package main

// cmd_ui.go - `sift ui`: start the CISO Web Console with one flag set.

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// cmdUI launches the dashboard sub-binary on 127.0.0.1 and, with --open, opens
// the default browser at the chosen workspace.
func cmdUI() {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	port := fs.Int("port", 8899, "console port on 127.0.0.1")
	mode := fs.String("mode", "banking", "initial workspace: banking|standalone")
	open := fs.Bool("open", false, "open the default browser")
	if err := fs.Parse(os.Args[2:]); err != nil {
		if err == flag.ErrHelp {
			fmt.Println("usage: sift ui [--port 8899] [--mode banking|standalone] [--open]")
			return
		}
		fatal(fmt.Errorf("ui: %w", err))
	}
	m := strings.ToLower(strings.TrimSpace(*mode))
	if m != "banking" && m != "standalone" {
		fatal(fmt.Errorf("ui: --mode must be banking or standalone, got %q", *mode))
	}
	if *port <= 0 || *port > 65535 {
		fatal(fmt.Errorf("ui: --port must be 1..65535, got %d", *port))
	}
	addr := fmt.Sprintf("127.0.0.1:%d", *port)
	if *open {
		// The dashboard blocks serving; open the browser from a short-lived
		// goroutine once the listener has had time to bind.
		url := fmt.Sprintf("http://%s/#mode=%s", addr, m)
		go func() {
			time.Sleep(800 * time.Millisecond)
			openBrowser(url)
		}()
	}
	os.Args = uiDashboardArgv(addr)
	cmdDashboard()
}

// uiDashboardArgv is the dashboard invocation `sift ui` hands to the
// sub-binary dispatcher. os.Args[2:] must be exactly the dashboard flags:
// with a two-element slice the "--listen" flag was silently dropped and the
// dashboard always bound its default port.
func uiDashboardArgv(addr string) []string {
	return []string{"sift", "dashboard", "--listen", addr}
}
