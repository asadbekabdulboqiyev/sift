package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
)

// doctorStatus is the outcome of a single doctor check.
type doctorStatus string

const (
	doctorPass doctorStatus = "pass"
	doctorWarn doctorStatus = "warn"
	doctorFail doctorStatus = "fail"
	doctorSkip doctorStatus = "skip"
)

// doctorCheck is one diagnostic result.
type doctorCheck struct {
	Name       string       `json:"name"`
	Status     doctorStatus `json:"status"`
	Detail     string       `json:"detail"`
	LatencyMS  float64      `json:"latency_ms,omitempty"`
	Enterprise bool         `json:"enterprise,omitempty"`
}

// doctorReport is the full diagnostic output.
type doctorReport struct {
	Checks []doctorCheck `json:"checks"`
	OK     bool          `json:"ok"`
}

// doctorOptions configures a doctor run.
type doctorOptions struct {
	Enterprise bool
	JSON       bool
	NTPServer  string
	Timeout    time.Duration
	Home       string
}

// buildDoctorReport aggregates checks. OK is true when no check has status fail.
func buildDoctorReport(checks []doctorCheck) doctorReport {
	ok := true
	for _, c := range checks {
		if c.Status == doctorFail {
			ok = false
			break
		}
	}
	return doctorReport{Checks: checks, OK: ok}
}

// renderDoctorJSON renders the report as indented JSON. HTML escaping is off
// so details like ">= 65535" stay readable for an operator eyeballing the
// output; the result is still ordinary JSON.
func renderDoctorJSON(r doctorReport) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		return nil, fmt.Errorf("doctor: render json: %w", err)
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// cmdDoctor implements `sift doctor`: pre-flight diagnostics for local and
// enterprise deployments.
func cmdDoctor() {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	enterprise := fs.Bool("enterprise", false, "include connectivity checks for configured enterprise services")
	jsonOut := fs.Bool("json", false, "emit machine-readable JSON output")
	ntpServer := fs.String("ntp-server", "", "NTP server for clock-skew checking (empty = skip)")
	timeout := fs.Duration("timeout", 3*time.Second, "per network probe timeout")
	home := fs.String("home", authz.ConfigHome(), "Sift home directory")

	if err := fs.Parse(os.Args[2:]); err != nil {
		if err == flag.ErrHelp {
			doctorUsage(os.Stdout)
			return
		}
		fmt.Fprintln(os.Stderr, "doctor:", err)
		exitProcess(2)
	}

	opts := doctorOptions{
		Enterprise: *enterprise,
		JSON:       *jsonOut,
		NTPServer:  strings.TrimSpace(*ntpServer),
		Timeout:    *timeout,
		Home:       strings.TrimSpace(*home),
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 3 * time.Second
	}
	if opts.Home == "" {
		opts.Home = authz.ConfigHome()
	}

	report := buildDoctorReport(runDoctorChecks(opts))
	if opts.JSON {
		b, err := renderDoctorJSON(report)
		if err != nil {
			fmt.Fprintln(os.Stderr, err.Error())
			exitProcess(1)
		}
		fmt.Println(string(b))
	} else {
		renderDoctorHuman(os.Stdout, report)
	}
	if !report.OK {
		exitProcess(1)
	}
}

// runDoctorChecks gathers local checks and, when configured, enterprise checks.
func runDoctorChecks(opts doctorOptions) []doctorCheck {
	checks := []doctorCheck{
		checkOpenFiles(),
		checkMemlock(),
		checkKeyPermissions(opts.Home),
		checkTrustStore(opts.Home),
		checkClock(opts.NTPServer, opts.Timeout),
		checkBinaryPath(),
	}
	if opts.Enterprise {
		checks = append(checks, runDoctorEnterpriseChecks(opts.Timeout)...)
	}
	return checks
}

// checkKeyPermissions walks the Sift home directory (bounded depth, skipping
// symlinks) for private-key-like files and fails when any is group/other
// accessible.
func checkKeyPermissions(home string) doctorCheck {
	if strings.TrimSpace(home) == "" {
		return doctorCheck{Name: "key_permissions", Status: doctorSkip, Detail: "no home directory configured"}
	}
	if runtime.GOOS == "windows" {
		// Windows has no POSIX mode bits: os.Chmod(0600) reads back 0666 and a
		// mode-based verdict would be a false failure. ACLs are the real
		// control there, and they belong to the deployment.
		return doctorCheck{Name: "key_permissions", Status: doctorSkip, Detail: "POSIX file modes do not apply on Windows; protect the key directory with ACLs"}
	}
	info, err := os.Stat(home)
	if err != nil {
		if os.IsNotExist(err) {
			return doctorCheck{Name: "key_permissions", Status: doctorPass, Detail: fmt.Sprintf("home %s does not exist (no keys to check)", home)}
		}
		return doctorCheck{Name: "key_permissions", Status: doctorWarn, Detail: fmt.Sprintf("stat %s: %v", home, err)}
	}
	if !info.IsDir() {
		return doctorCheck{Name: "key_permissions", Status: doctorWarn, Detail: fmt.Sprintf("%s is not a directory", home)}
	}

	var checked int
	var insecure []string
	walkErr := walkKeyFiles(home, 0, 3, func(path string, mode os.FileMode) {
		checked++
		if mode.Perm()&0o077 != 0 {
			insecure = append(insecure, fmt.Sprintf("%s (%#o)", path, mode.Perm()))
		}
	})
	if walkErr != nil {
		return doctorCheck{Name: "key_permissions", Status: doctorWarn, Detail: fmt.Sprintf("scan %s: %v", home, walkErr)}
	}
	if len(insecure) > 0 {
		detail := fmt.Sprintf("%d insecure private-key file(s): %s", len(insecure), strings.Join(insecure, ", "))
		return doctorCheck{Name: "key_permissions", Status: doctorFail, Detail: detail}
	}
	if checked == 0 {
		return doctorCheck{Name: "key_permissions", Status: doctorPass, Detail: fmt.Sprintf("no private-key files found under %s", home)}
	}
	return doctorCheck{Name: "key_permissions", Status: doctorPass, Detail: fmt.Sprintf("%d private-key file(s) have strict permissions", checked)}
}

// walkKeyFiles visits files under dir up to maxDepth. Symlinks are skipped.
func walkKeyFiles(dir string, depth, maxDepth int, fn func(path string, mode os.FileMode)) error {
	if depth > maxDepth {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := e.Name()
		full := filepath.Join(dir, name)
		info, err := e.Info()
		if err != nil {
			// Skip entries we cannot stat.
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if e.IsDir() {
			if err := walkKeyFiles(full, depth+1, maxDepth, fn); err != nil {
				return err
			}
			continue
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if isPrivateKeyName(name) {
			fn(full, info.Mode())
		}
	}
	return nil
}

// isPrivateKeyName reports whether a file name looks like a private key.
func isPrivateKeyName(name string) bool {
	lower := strings.ToLower(name)
	switch {
	case strings.HasSuffix(lower, ".key"):
		return true
	case strings.HasSuffix(lower, ".pem"):
		return true
	case strings.HasPrefix(lower, "id_"):
		return true
	case strings.HasSuffix(lower, ".p12"):
		return true
	case strings.HasSuffix(lower, ".pfx"):
		return true
	default:
		return false
	}
}

// checkTrustStore verifies the default trust store presence. The trust store
// is the out-of-band issuer anchor used by verify/certificate
// (<home>/trust.json, see defaultTrustStorePath).
func checkTrustStore(home string) doctorCheck {
	path := filepath.Join(home, "trust.json")
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return doctorCheck{
				Name:   "trust_store",
				Status: doctorWarn,
				Detail: fmt.Sprintf("missing %s (a fresh install may not have one; run 'sift trust add' to pin an issuer)", path),
			}
		}
		return doctorCheck{
			Name:   "trust_store",
			Status: doctorWarn,
			Detail: fmt.Sprintf("cannot stat %s: %v", path, err),
		}
	}
	if info.IsDir() {
		return doctorCheck{Name: "trust_store", Status: doctorPass, Detail: fmt.Sprintf("present (directory) %s", path)}
	}
	return doctorCheck{Name: "trust_store", Status: doctorPass, Detail: fmt.Sprintf("present %s", path)}
}

// checkClock performs a local sanity check and, when ntpServer is set, an
// SNTP skew probe.
func checkClock(ntpServer string, timeout time.Duration) doctorCheck {
	now := time.Now().UTC()
	min := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	max := time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
	if now.Before(min) || !now.Before(max) {
		return doctorCheck{
			Name:   "clock",
			Status: doctorFail,
			Detail: fmt.Sprintf("system clock is outside plausible range: %s", now.Format(time.RFC3339)),
		}
	}
	if strings.TrimSpace(ntpServer) == "" {
		return doctorCheck{
			Name:   "clock",
			Status: doctorSkip,
			Detail: fmt.Sprintf("local time %s looks plausible; set --ntp-server to check clock skew", now.Format(time.RFC3339)),
		}
	}
	offset, serverTime, err := queryNTP(ntpServer, timeout)
	if err != nil {
		return doctorCheck{
			Name:   "clock",
			Status: doctorWarn,
			Detail: fmt.Sprintf("ntp query %s failed: %v (local %s)", ntpServer, err, now.Format(time.RFC3339)),
		}
	}
	abs := offset
	if abs < 0 {
		abs = -abs
	}
	detail := fmt.Sprintf("offset %s (server %s, local %s)", offset.Round(time.Millisecond), serverTime.Format(time.RFC3339), now.Format(time.RFC3339))
	switch {
	case abs > 5*time.Minute:
		return doctorCheck{Name: "clock", Status: doctorFail, Detail: detail}
	case abs > 1*time.Minute:
		return doctorCheck{Name: "clock", Status: doctorWarn, Detail: detail}
	default:
		return doctorCheck{Name: "clock", Status: doctorPass, Detail: detail}
	}
}

// runDoctorEnterpriseChecks probes configured enterprise services. Each check
// is skipped when unconfigured. Credentials are never printed.
func runDoctorEnterpriseChecks(timeout time.Duration) []doctorCheck {
	return []doctorCheck{
		checkPostgres(timeout),
		checkVault(timeout),
		checkS3(timeout),
		checkSIEM(timeout),
	}
}

// checkPostgres dials the configured Postgres host:port. No authentication.
func checkPostgres(timeout time.Duration) doctorCheck {
	dsn := strings.TrimSpace(os.Getenv("SIFT_DATABASE_URL"))
	if dsn == "" {
		dsn = strings.TrimSpace(os.Getenv("DATABASE_URL"))
	}
	if dsn == "" {
		return doctorCheck{Name: "postgres", Status: doctorSkip, Detail: "not configured (set SIFT_DATABASE_URL or DATABASE_URL)", Enterprise: true}
	}
	addr, detailAddr, err := postgresAddrFromDSN(dsn)
	if err != nil {
		return doctorCheck{Name: "postgres", Status: doctorFail, Detail: fmt.Sprintf("invalid DSN: %v", err), Enterprise: true}
	}
	lat, err := dialLatency("tcp", addr, timeout)
	if err != nil {
		return doctorCheck{Name: "postgres", Status: doctorFail, Detail: fmt.Sprintf("dial %s: %v", detailAddr, err), Enterprise: true}
	}
	return doctorCheck{Name: "postgres", Status: doctorPass, Detail: fmt.Sprintf("tcp connect %s ok", detailAddr), LatencyMS: latencyMS(lat), Enterprise: true}
}

// postgresAddrFromDSN extracts a host:port from a postgres DSN/URL without
// exposing credentials.
func postgresAddrFromDSN(dsn string) (addr string, redacted string, err error) {
	// URL form: postgres://user:pass@host:port/db?...
	if strings.Contains(dsn, "://") {
		u, perr := url.Parse(dsn)
		if perr != nil {
			return "", "", fmt.Errorf("parse url: %w", perr)
		}
		host := u.Hostname()
		port := u.Port()
		if host == "" {
			return "", "", fmt.Errorf("missing host")
		}
		if port == "" {
			port = "5432"
		}
		addr = net.JoinHostPort(host, port)
		return addr, addr, nil
	}
	// Keyword/value form: host=... port=... user=...
	fields := strings.Fields(dsn)
	host, port := "", "5432"
	for _, f := range fields {
		k, v, ok := strings.Cut(f, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(k) {
		case "host":
			host = v
		case "port":
			port = v
		}
	}
	if host == "" {
		return "", "", fmt.Errorf("missing host")
	}
	addr = net.JoinHostPort(host, port)
	return addr, addr, nil
}

// checkVault probes VAULT_ADDR /v1/sys/health.
func checkVault(timeout time.Duration) doctorCheck {
	raw := strings.TrimSpace(os.Getenv("VAULT_ADDR"))
	if raw == "" {
		return doctorCheck{Name: "vault", Status: doctorSkip, Detail: "not configured (set VAULT_ADDR)", Enterprise: true}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return doctorCheck{Name: "vault", Status: doctorFail, Detail: fmt.Sprintf("invalid VAULT_ADDR: %v", err), Enterprise: true}
	}
	healthURL := strings.TrimRight(raw, "/") + "/v1/sys/health"
	status, lat, err := httpHealthStatus(healthURL, timeout)
	redacted := redactURL(raw)
	if err != nil {
		return doctorCheck{Name: "vault", Status: doctorFail, Detail: fmt.Sprintf("GET %s/v1/sys/health: %v", redacted, err), Enterprise: true}
	}
	detail := fmt.Sprintf("GET %s/v1/sys/health -> %d", redacted, status)
	switch {
	case status == 501 || status == 503:
		return doctorCheck{Name: "vault", Status: doctorWarn, Detail: detail, LatencyMS: latencyMS(lat), Enterprise: true}
	case status < 500:
		return doctorCheck{Name: "vault", Status: doctorPass, Detail: detail, LatencyMS: latencyMS(lat), Enterprise: true}
	default:
		return doctorCheck{Name: "vault", Status: doctorFail, Detail: detail, LatencyMS: latencyMS(lat), Enterprise: true}
	}
}

// checkS3 dials the configured S3 endpoint.
func checkS3(timeout time.Duration) doctorCheck {
	raw := strings.TrimSpace(os.Getenv("S3_ENDPOINT"))
	source := "S3_ENDPOINT"
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv("AWS_ENDPOINT_URL"))
		source = "AWS_ENDPOINT_URL"
	}
	if raw == "" {
		return doctorCheck{Name: "s3", Status: doctorSkip, Detail: "not configured (set S3_ENDPOINT or AWS_ENDPOINT_URL)", Enterprise: true}
	}
	addr, display, err := endpointHostPort(raw, "443")
	if err != nil {
		return doctorCheck{Name: "s3", Status: doctorFail, Detail: fmt.Sprintf("invalid %s: %v", source, err), Enterprise: true}
	}
	lat, err := dialLatency("tcp", addr, timeout)
	if err != nil {
		return doctorCheck{Name: "s3", Status: doctorFail, Detail: fmt.Sprintf("dial %s: %v", display, err), Enterprise: true}
	}
	return doctorCheck{Name: "s3", Status: doctorPass, Detail: fmt.Sprintf("tcp connect %s ok", display), LatencyMS: latencyMS(lat), Enterprise: true}
}

// checkSIEM dials configured SIEM endpoints (syslog TCP addr and/or webhook).
func checkSIEM(timeout time.Duration) doctorCheck {
	syslogAddr := strings.TrimSpace(os.Getenv("SIFT_SIEM_ADDR"))
	webhook := strings.TrimSpace(os.Getenv("SIFT_SIEM_WEBHOOK"))
	if syslogAddr == "" && webhook == "" {
		return doctorCheck{Name: "siem", Status: doctorSkip, Detail: "not configured (set SIFT_SIEM_ADDR and/or SIFT_SIEM_WEBHOOK)", Enterprise: true}
	}
	var details []string
	var maxLat time.Duration
	status := doctorPass
	if syslogAddr != "" {
		addr, display, err := endpointHostPort(syslogAddr, "6514")
		if err != nil {
			status = doctorFail
			details = append(details, fmt.Sprintf("syslog addr invalid: %v", err))
		} else {
			lat, derr := dialLatency("tcp", addr, timeout)
			if derr != nil {
				status = doctorFail
				details = append(details, fmt.Sprintf("syslog %s: %v", display, derr))
			} else {
				details = append(details, fmt.Sprintf("syslog %s ok", display))
				if lat > maxLat {
					maxLat = lat
				}
			}
		}
	}
	if webhook != "" {
		addr, display, err := endpointHostPort(webhook, "443")
		if err != nil {
			status = doctorFail
			details = append(details, fmt.Sprintf("webhook invalid: %v", err))
		} else {
			lat, derr := dialLatency("tcp", addr, timeout)
			if derr != nil {
				status = doctorFail
				details = append(details, fmt.Sprintf("webhook %s: %v", display, derr))
			} else {
				details = append(details, fmt.Sprintf("webhook %s ok", display))
				if lat > maxLat {
					maxLat = lat
				}
			}
		}
	}
	return doctorCheck{Name: "siem", Status: status, Detail: strings.Join(details, "; "), LatencyMS: latencyMS(maxLat), Enterprise: true}
}

// endpointHostPort extracts host:port from a raw address, URL, or host:port.
// Credentials are never returned. defaultPort is used when no port is present.
func endpointHostPort(raw, defaultPort string) (addr, display string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", fmt.Errorf("empty address")
	}
	// URL form.
	if strings.Contains(raw, "://") {
		u, perr := url.Parse(raw)
		if perr != nil {
			return "", "", fmt.Errorf("parse url: %w", perr)
		}
		host := u.Hostname()
		if host == "" {
			return "", "", fmt.Errorf("missing host")
		}
		port := u.Port()
		if port == "" {
			if u.Scheme == "http" {
				port = "80"
			} else {
				port = defaultPort
			}
		}
		addr = net.JoinHostPort(host, port)
		return addr, addr, nil
	}
	// host:port or bare host.
	host, port, splitErr := net.SplitHostPort(raw)
	if splitErr != nil {
		// Maybe bare host.
		host = raw
		port = defaultPort
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return "", "", fmt.Errorf("missing host")
	}
	addr = net.JoinHostPort(host, port)
	return addr, addr, nil
}

// redactURL returns a URL without userinfo.
func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid-url>"
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return strings.TrimRight(u.String(), "/")
}

// dialLatency measures a TCP dial. The connection is closed immediately.
func dialLatency(network, addr string, timeout time.Duration) (time.Duration, error) {
	start := time.Now()
	// #nosec G704 -- addr comes from operator configuration (env/flag), never from user input.
	conn, err := net.DialTimeout(network, addr, timeout)
	lat := time.Since(start)
	if err != nil {
		return lat, err
	}
	_ = conn.Close()
	return lat, nil
}

// httpHealthStatus performs a GET and returns the status code and latency.
func httpHealthStatus(rawURL string, timeout time.Duration) (int, time.Duration, error) {
	client := &http.Client{Timeout: timeout}
	start := time.Now()
	// #nosec G704 -- rawURL is an operator-configured service endpoint.
	resp, err := client.Get(rawURL)
	lat := time.Since(start)
	if err != nil {
		return 0, lat, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, lat, nil
}

func latencyMS(d time.Duration) float64 {
	if d <= 0 {
		return 0
	}
	return float64(d) / float64(time.Millisecond)
}

// renderDoctorHuman prints an aligned human-readable report.
func renderDoctorHuman(w io.Writer, r doctorReport) {
	nameWidth := 0
	for _, c := range r.Checks {
		if len(c.Name) > nameWidth {
			nameWidth = len(c.Name)
		}
	}
	var passed, warned, failed, skipped int
	for _, c := range r.Checks {
		switch c.Status {
		case doctorPass:
			passed++
		case doctorWarn:
			warned++
		case doctorFail:
			failed++
		case doctorSkip:
			skipped++
		}
		line := fmt.Sprintf("%-4s  %-*s  %s", strings.ToUpper(string(c.Status)), nameWidth, c.Name, c.Detail)
		if c.LatencyMS > 0 {
			line += fmt.Sprintf(" (%.1fms)", c.LatencyMS)
		}
		_, _ = fmt.Fprintln(w, line)
	}
	_, _ = fmt.Fprintf(w, "doctor: %d passed, %d warned, %d failed, %d skipped\n", passed, warned, failed, skipped)
	if r.OK {
		_, _ = fmt.Fprintln(w, "ok")
	} else {
		_, _ = fmt.Fprintln(w, "not ok")
	}
}

func doctorUsage(w io.Writer) {
	_, _ = fmt.Fprint(w, `Usage: sift doctor [flags]

Pre-flight diagnostics for local and enterprise deployments.

Flags:
  --enterprise         include connectivity checks for configured enterprise services
  --json               emit machine-readable JSON output
  --ntp-server string  NTP server for clock-skew checking (empty = skip)
  --timeout duration   per network probe timeout (default 3s)
  --home string        Sift home directory (default: $SIFT_HOME or ~/.Sift)

Checks:
  open_files     RLIMIT_NOFILE (unix)
  memlock        mlock capability (unix)
  key_permissions private key files under --home
  trust_store    issuer trust store presence
  clock          local sanity and optional NTP skew

Enterprise checks (--enterprise, skipped when unconfigured):
  postgres  SIFT_DATABASE_URL / DATABASE_URL (TCP dial only)
  vault     VAULT_ADDR /v1/sys/health
  s3        S3_ENDPOINT / AWS_ENDPOINT_URL (TCP dial only)
  siem      SIFT_SIEM_ADDR / SIFT_SIEM_WEBHOOK (TCP dial only)

Exit status: 0 when no check fails, 1 otherwise.
`)
}

func checkBinaryPath() doctorCheck {
	const name = "binary-path"
	self, _ := os.Executable()
	gobin := strings.TrimSpace(os.Getenv("GOBIN"))
	if gobin == "" {
		gopath := strings.TrimSpace(os.Getenv("GOPATH"))
		if gopath == "" {
			gopath = filepath.Join(os.Getenv("HOME"), "go")
		}
		gobin = filepath.Join(gopath, "bin")
	}
	want := filepath.Join(gobin, "sift")
	found, err := exec.LookPath("sift")
	if err != nil {
		return doctorCheck{Name: name, Status: doctorWarn, Detail: fmt.Sprintf("sift not found in PATH; expected %s (self: %s)", want, self)}
	}
	foundAbs, _ := filepath.Abs(found)
	wantAbs, _ := filepath.Abs(want)
	if foundAbs != "" && wantAbs != "" && foundAbs != wantAbs {
		// also check if want exists
		if _, statErr := os.Stat(wantAbs); statErr == nil { // #nosec G703 -- path is derived from local PATH/GOPATH lookup, not untrusted input
			return doctorCheck{Name: name, Status: doctorWarn, Detail: fmt.Sprintf("PATH resolves to %s, but %s also exists; older duplicate may run instead of the freshly installed binary", foundAbs, wantAbs)}
		}
		return doctorCheck{Name: name, Status: doctorWarn, Detail: fmt.Sprintf("PATH resolves to %s (expected %s)", foundAbs, wantAbs)}
	}
	return doctorCheck{Name: name, Status: doctorPass, Detail: fmt.Sprintf("sift resolves to %s", foundAbs)}
}
