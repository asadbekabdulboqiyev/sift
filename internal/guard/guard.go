// Package guard enforces strict air-gapped operation: in air-gap mode no
// socket of this process may reach outside the local machine or the private
// network, whatever module asks for it.
//
// The guard is installed as a dial-level control (net.Dialer.Control), so it
// sees the resolved peer address of every connection attempt, not the name the
// caller used: a public DNS answer, an RDAP lookup, the NVD API or an OIDC
// discovery document are all refused the same way. In air-gap mode the process
// resolver is also replaced with one whose DNS dials go through the same
// control, so a public resolver cannot even be asked. Loopback, RFC1918 and
// IPv6 ULA addresses stay reachable (that is where a bank's internal targets
// live); everything else - public, link-local (including the 169.254.169.254
// metadata address), CGNAT, multicast, unspecified - is refused.
//
// Every refusal appends one JSON line to the air-gap audit trail and prints a
// diagnostic on stderr. The dial is refused even if the audit write fails:
// auditing is a record of the refusal, never a condition for it.
package guard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

var enabled atomic.Bool

// ErrBlocked is the sentinel wrapped by every refusal.
var ErrBlocked = errors.New("airgap: external egress is blocked in air-gapped mode")

// FromEnv reports whether SIFT_AIR_GAPPED asks for air-gap mode (1, true,
// yes or on).
func FromEnv() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("SIFT_AIR_GAPPED"))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// Enabled reports whether air-gap mode is on.
func Enabled() bool { return enabled.Load() }

// SetEnabled toggles air-gap mode.
func SetEnabled(v bool) { enabled.Store(v) }

// auditPath is where refusals are recorded. It defaults to
// <SIFT_HOME>/airgap-audit.jsonl; the CLI may point it at the shared audit
// directory explicitly.
var auditPath atomic.Value // string

// defaultAuditPath mirrors authz.ConfigHome without importing it: authz
// depends on the guard hook, so the guard cannot depend on authz.
func defaultAuditPath() string {
	home := strings.TrimSpace(os.Getenv("SIFT_HOME"))
	if home == "" {
		if d, err := os.UserHomeDir(); err == nil && d != "" {
			home = filepath.Join(d, ".Sift")
		} else {
			home = ".Sift"
		}
	}
	return filepath.Join(home, "airgap-audit.jsonl")
}

// SetAuditPath overrides the audit trail location (tests, or a caller that
// already resolved the Sift home).
func SetAuditPath(path string) { auditPath.Store(path) }

// AuditPath returns the current audit trail location.
func AuditPath() string {
	if p, ok := auditPath.Load().(string); ok && p != "" {
		return p
	}
	return defaultAuditPath()
}

// Event is one audit record.
type Event struct {
	Time    string `json:"ts"`
	Event   string `json:"event"`
	Network string `json:"network,omitempty"`
	Address string `json:"address"`
	Reason  string `json:"reason"`
}

// Record appends one refusal to the audit trail. A write error is returned to
// the caller but never unblocks the dial.
func Record(network, address, reason string) error {
	ev := Event{
		Time:    time.Now().UTC().Format(time.RFC3339Nano),
		Event:   "airgap.block",
		Network: network,
		Address: address,
		Reason:  reason,
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	path := AuditPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) // #nosec G304 -- operator-configured audit path.
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

// AllowedIP reports whether an address is inside the private network:
// loopback, RFC1918 or IPv6 ULA. Link-local, CGNAT, multicast, unspecified and
// every public address are not.
func AllowedIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate()
}

// CheckAddr judges one resolved dial address ("host:port" or "ip:port").
func CheckAddr(network, address string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		// The control hook sees resolved addresses; anything else is
		// unresolvable and therefore not allowed to leave.
		reason := fmt.Sprintf("cannot classify %q as an IP address", host)
		_ = Record(network, address, reason)
		return fmt.Errorf("%w: %s", ErrBlocked, reason)
	}
	if AllowedIP(ip) {
		return nil
	}
	reason := fmt.Sprintf("%s is outside the private network", ip)
	_ = Record(network, address, reason)
	fmt.Fprintf(os.Stderr, "airgap: blocked %s dial to %s (%s)\n", network, address, reason)
	return fmt.Errorf("%w: %s", ErrBlocked, reason)
}

// Control is a net.Dialer.Control-compatible hook: the circuit breaker and
// the emergency latch are checked even when air-gap mode is off.
func Control(network, address string, _ syscall.RawConn) error {
	return DialGuard(network, address)
}

// Dialer returns a dialer whose every connection goes through the guard.
func Dialer() *net.Dialer {
	return &net.Dialer{Timeout: 15 * time.Second, Control: Control}
}

// Resolver returns a resolver whose DNS dials go through the guard, so a
// public DNS server cannot be reached in air-gap mode while a local resolver
// still works.
func Resolver() *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			if err := CheckAddr(network, address); err != nil {
				return nil, err
			}
			return Dialer().DialContext(ctx, network, address)
		},
	}
}

// CheckURL judges a target URL: every address its host resolves to must be
// inside the private network. Resolution failure is a refusal (fail closed):
// in air-gap mode an unresolvable name is a name whose DNS answer was blocked
// or absent, and neither is a reason to connect.
func CheckURL(raw string) error {
	refuse := func(reason string) error {
		// A pre-flight refusal is a refusal like any dial-level one: it goes
		// into the same audit trail (the package contract is that every
		// refusal is recorded, and a CISO reading the trail must see the
		// blocked target, not just the ones that reached a dial).
		_ = Record("url", raw, reason)
		return fmt.Errorf("%w: %s", ErrBlocked, reason)
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return refuse(fmt.Sprintf("cannot parse target %q", raw))
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		if AllowedIP(ip) {
			return nil
		}
		return refuse(fmt.Sprintf("target %s is outside the private network", ip))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addrs) == 0 {
		return refuse(fmt.Sprintf("%s does not resolve inside the private network: %v", host, err))
	}
	for _, a := range addrs {
		if ip, ok := netip.AddrFromSlice(a.IP); !ok || !AllowedIP(ip) {
			return refuse(fmt.Sprintf("%s resolves to %s, outside the private network", host, a.IP))
		}
	}
	return nil
}

// Install enables air-gap mode process-wide and returns a restore function
// (tests use it; the CLI ignores it). It replaces net.DefaultResolver with the
// guarded resolver and the default HTTP transport's dialer with the guarded
// dialer, so code that never sees an explicit dialer (http.DefaultClient, the
// NVD/RDAP clients) is covered too.
func Install() (restore func()) {
	SetEnabled(true)
	prevResolver := net.DefaultResolver
	net.DefaultResolver = Resolver()

	tr, _ := http.DefaultTransport.(*http.Transport)
	var prevDial func(ctx context.Context, network, addr string) (net.Conn, error)
	if tr != nil {
		prevDial = tr.DialContext
		d := Dialer()
		tr.DialContext = d.DialContext
	}
	return func() {
		SetEnabled(false)
		net.DefaultResolver = prevResolver
		if tr != nil {
			tr.DialContext = prevDial
		}
	}
}
