package main

// cmd_run_pprof.go - the --pprof endpoint for long runs.
//
// A soak is profiled while it runs: the heap and goroutine profiles are what
// turn "it stayed up" into "it did not grow". The endpoint is loopback-only
// and lives exactly as long as the run.

import (
	"fmt"
	"net"
	"net/http"
	"net/http/pprof"
	"os"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/shared"
)

// startRunPprof serves the standard pprof handlers on addr and returns a stop
// function plus the URL that is actually served ("" when disabled or refused).
// A non-loopback address is refused: a profile describes memory contents and
// must never be reachable from the network. It never fails a run - a profile
// endpoint is diagnostic.
func startRunPprof(addr string) (stop func(), served string) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return func() {}, ""
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pprof: %q is not a host:port address\n", addr)
		return func() {}, ""
	}
	if host == "" || !shared.IsLoopbackHost(host) {
		fmt.Fprintf(os.Stderr, "pprof: refusing %q: only a loopback address may serve profiles\n", addr)
		return func() {}, ""
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(host, port))
	if err != nil {
		fmt.Fprintf(os.Stderr, "pprof: cannot listen on %s: %v\n", addr, err)
		return func() {}, ""
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// DNS rebinding: the Host header is the browser's, not the socket's,
		// so a page on evil.example can reach 127.0.0.1 with its own Host.
		h := r.Host
		if host, _, err := net.SplitHostPort(h); err == nil {
			h = host
		}
		if h != "" && !shared.IsLoopbackHost(h) {
			http.Error(w, "pprof: loopback hosts only", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	served = "http://" + ln.Addr().String() + "/debug/pprof/"
	fmt.Fprintf(os.Stderr, "pprof: serving %s (heap, goroutine, profile)\n", served)
	return func() { _ = srv.Close() }, served
}
