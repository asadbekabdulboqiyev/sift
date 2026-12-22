package authz

// battery_test.go - consent semantics pinned beyond the existing policy tests:
// which rule wins, what a wildcard/CIDR may never authorize, how modes parse,
// and how decisions explain themselves.

import (
	"net"
	"strings"
	"testing"
	"time"
)

// batteryTarget builds a resolved target from a literal address (and a host
// name when one is given).
func batteryTarget(host, ip string) Target {
	if host == "" {
		host = ip
	}
	addr := net.ParseIP(ip)
	return Target{Host: host, IPs: []net.IP{addr}, Classes: []Class{ClassifyIP(addr)}}
}

// TestNamedRuleWinsOverWildcard: a rule that names the target must beat a
// broad rule even when the broad one comes first in the file.
func TestNamedRuleWinsOverWildcard(t *testing.T) {
	now := time.Now()
	for _, rules := range [][]Rule{
		{{Pattern: "*.example.com", Approver: "wild"}, {Pattern: "api.example.com", Approver: "named"}},
		{{Pattern: "api.example.com", Approver: "named"}, {Pattern: "*.example.com", Approver: "wild"}},
	} {
		p := Policy{Mode: ModeStrict, Rules: rules}
		d := p.Check(Target{Host: "api.example.com", Classes: []Class{ClassPublic}}, OpLoadTest, now)
		if !d.Allowed || d.Rule != "api.example.com" {
			t.Errorf("rules %v: decision = %+v, want the named rule to win", rules, d)
		}
		if !strings.Contains(d.Reason, "named") {
			t.Errorf("rules %v: reason %q does not name the winning approver", rules, d.Reason)
		}
	}
}

// TestParseModeAliasesAndErrors: config files in the wild use every spelling;
// unknown values must be an error, never a silent permissive fallback.
func TestParseModeAliasesAndErrors(t *testing.T) {
	for _, s := range []string{"", "permissive", "standard", "default", " PERMISSIVE "} {
		if m, err := ParseMode(s); err != nil || m != ModePermissive {
			t.Errorf("ParseMode(%q) = %v, %v; want permissive", s, m, err)
		}
	}
	for _, s := range []string{"strict", "Strict"} {
		if m, err := ParseMode(s); err != nil || m != ModeStrict {
			t.Errorf("ParseMode(%q) = %v, %v; want strict", s, m, err)
		}
	}
	if _, err := ParseMode("yolo"); err == nil || !strings.Contains(err.Error(), "unknown authz mode") {
		t.Errorf("ParseMode(yolo) error = %v", err)
	}
}

// TestOperationString: the names land in audit records, so they are pinned.
func TestOperationString(t *testing.T) {
	want := map[Operation]string{
		OpLoadTest:    "run",
		OpScan:        "scan",
		OpPentest:     "pentest",
		OpCertIssue:   "cert:issue",
		OpCertRevoke:  "cert:revoke",
		Operation(42): "op(42)",
	}
	for op, name := range want {
		if got := op.String(); got != name {
			t.Errorf("Operation(%d).String() = %q, want %q", int(op), got, name)
		}
	}
}

// TestNamesTargetRejectsCIDRIncludingSingleHost: a /32 is still a range, not a
// named host - consent must never depend on subnet arithmetic.
func TestNamesTargetRejectsCIDRIncludingSingleHost(t *testing.T) {
	cases := map[string]bool{
		"10.0.0.1/32":    false,
		"::1/128":        false,
		"*.example.com":  false,
		"*":              false,
		"":               false,
		"example.com":    true,
		"10.0.0.1":       true,
		"api.example.uz": true,
	}
	for pattern, want := range cases {
		if got := (Rule{Pattern: pattern}).namesTarget(); got != want {
			t.Errorf("namesTarget(%q) = %v, want %v", pattern, got, want)
		}
	}
}

// TestWildcardMatchesSubdomainsOnly: "*.example.com" covers subdomains and
// nothing else - not the apex, not a look-alike suffix.
func TestWildcardMatchesSubdomainsOnly(t *testing.T) {
	r := Rule{Pattern: "*.Example.COM"}
	cases := map[string]bool{
		"a.example.com":         true,
		"deep.a.example.com":    true,
		"example.com":           false,
		"notexample.com":        false,
		"a.example.com.evil.io": false,
	}
	for host, want := range cases {
		if got := r.matches(Target{Host: host}); got != want {
			t.Errorf("matches(%q) = %v, want %v", host, got, want)
		}
	}
}

// TestCIDRRuleMatchesResolvedAddressesOnly: a CIDR rule is checked against the
// resolved addresses, never against the host string, and an unparsable block
// matches nothing.
func TestCIDRRuleMatchesResolvedAddressesOnly(t *testing.T) {
	r := Rule{Pattern: "10.0.0.0/8"}
	if !r.matches(batteryTarget("internal.example", "10.1.2.3")) {
		t.Error("10.0.0.0/8 did not match a resolved 10.1.2.3")
	}
	if r.matches(Target{Host: "10.1.2.3"}) {
		t.Error("10.0.0.0/8 matched a bare host string with no resolved address")
	}
	if r.matches(batteryTarget("other.example", "192.168.1.1")) {
		t.Error("10.0.0.0/8 matched 192.168.1.1")
	}
	if (Rule{Pattern: "10.0.0.0/33"}).matches(batteryTarget("", "10.1.2.3")) {
		t.Error("an invalid CIDR matched")
	}
	if !(Rule{Pattern: "2001:db8::/32"}).matches(batteryTarget("", "2001:db8::1")) {
		t.Error("an IPv6 CIDR did not match its own range")
	}
}

// TestAuthorizedByNeedsNamedActiveRuleAndExactTicket: --authorized is consent
// by a named approver for this host and this ticket, nothing weaker.
func TestAuthorizedByNeedsNamedActiveRuleAndExactTicket(t *testing.T) {
	now := time.Now()
	tgt := batteryTarget("api.example.com", "203.0.113.9")
	named := Rule{Pattern: "api.example.com", Ticket: "T-1", Approver: "A"}
	cases := []struct {
		name   string
		rules  []Rule
		ticket string
		ok     bool
	}{
		{"named active rule with the ticket", []Rule{named}, "T-1", true},
		{"wrong ticket", []Rule{named}, "T-2", false},
		{"empty ticket never matches", []Rule{{Pattern: "api.example.com", Approver: "A"}}, "", false},
		{"expired rule", []Rule{{Pattern: "api.example.com", Ticket: "T-1", Until: now.Add(-time.Hour)}}, "T-1", false},
		{"wildcard rule", []Rule{{Pattern: "*.example.com", Ticket: "T-1"}}, "T-1", false},
		{"cidr rule", []Rule{{Pattern: "203.0.113.0/24", Ticket: "T-1"}}, "T-1", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := Policy{Mode: ModePermissive, Rules: c.rules}
			pattern, ok := p.AuthorizedBy(tgt, c.ticket, now)
			if ok != c.ok {
				t.Fatalf("AuthorizedBy = %q, %v; want ok=%v", pattern, ok, c.ok)
			}
			if ok && pattern != "api.example.com" {
				t.Errorf("AuthorizedBy pattern = %q", pattern)
			}
		})
	}
}

// TestDecisionReasonCarriesApproverAndTicket: the reason is what a human reads
// in the audit log, so it names the rule, the approver and the ticket.
func TestDecisionReasonCarriesApproverAndTicket(t *testing.T) {
	now := time.Now()
	tgt := batteryTarget("api.example.com", "203.0.113.9")

	p := Policy{Rules: []Rule{{Pattern: "api.example.com", Approver: "Alice", Ticket: "CHG-7"}}}
	if d := p.Check(tgt, OpLoadTest, now); d.Reason != "covered by authorization (api.example.com, Alice, ticket CHG-7)" {
		t.Errorf("reason = %q", d.Reason)
	}

	p = Policy{Rules: []Rule{{Pattern: "api.example.com"}}}
	if d := p.Check(tgt, OpLoadTest, now); d.Reason != "covered by authorization (api.example.com, unspecified approver)" {
		t.Errorf("reason without an approver = %q", d.Reason)
	}

	meta := batteryTarget("", "169.254.169.254")
	p = Policy{Rules: []Rule{{Pattern: "169.254.169.254", Approver: "Bob"}}}
	if d := p.Check(meta, OpLoadTest, now); !d.Allowed || !strings.Contains(d.Reason, "metadata explicitly authorized") {
		t.Errorf("metadata reason = %q, allowed=%v", d.Reason, d.Allowed)
	}
}

// TestAddEnvRulesInvalidExpiryStaysAPattern: "pattern@timestamp" splits only
// when the timestamp is valid RFC3339; otherwise the token stays one pattern
// (it is a hostname, not a silently dropped rule).
func TestAddEnvRulesInvalidExpiryStaysAPattern(t *testing.T) {
	p := DefaultPolicy()
	if err := p.AddEnvRules("host.example.com@not-a-date, other.example.com@2030-01-01T00:00:00Z, ,"); err != nil {
		t.Fatal(err)
	}
	if len(p.Rules) != 2 {
		t.Fatalf("got %d rules, want 2: %+v", len(p.Rules), p.Rules)
	}
	if p.Rules[0].Pattern != "host.example.com@not-a-date" || !p.Rules[0].Until.IsZero() {
		t.Errorf("invalid expiry was not kept as a plain pattern: %+v", p.Rules[0])
	}
	if p.Rules[1].Pattern != "other.example.com" || p.Rules[1].Until.IsZero() {
		t.Errorf("valid expiry was not split: %+v", p.Rules[1])
	}
}

// TestPermissionSetAddOverwritesAndCheckReadsBothDimensions: one key holds one
// permission (the last Add wins), and Check consults both the map key and the
// struct field - either may be the wildcard.
func TestPermissionSetAddOverwritesAndCheckReadsBothDimensions(t *testing.T) {
	ps := PermissionSet{}
	ps.Add(Permission{Operation: OpCertIssue, Resource: "certificate", Approver: "first"})
	ps.Add(Permission{Operation: OpCertIssue, Resource: "certificate", Approver: "second"})
	if got := ps[OpCertIssue]["certificate"].Approver; got != "second" {
		t.Errorf("Add did not overwrite: approver = %q", got)
	}
	if !ps.Check(OpCertIssue, "certificate", "") {
		t.Error("exact permission did not grant")
	}

	star := PermissionSet{}
	star.Add(Permission{Operation: OpScan, Resource: "*"})
	if !star.Check(OpScan, "anything", "") {
		t.Error(`a permission with Resource "*" did not grant an arbitrary resource`)
	}

	hand := PermissionSet{OpScan: {"scan": {Operation: OpScan, Resource: "certificate"}}}
	if !hand.Check(OpScan, "scan", "") {
		t.Error("the map key no longer grants its resource")
	}
	if !hand.Check(OpScan, "certificate", "") {
		t.Error("the struct field no longer grants its resource")
	}
	if hand.Check(OpScan, "other", "") {
		t.Error("a hand-built set granted an unrelated resource")
	}
}

// TestAllowPrivateOpensOnlyRFC1918: allow_private is for private lab networks;
// it must not unlock CGNAT, link-local, multicast, reserved or metadata.
func TestAllowPrivateOpensOnlyRFC1918(t *testing.T) {
	p := Policy{Mode: ModePermissive, AllowPrivate: true}
	now := time.Now()
	cases := map[string]bool{
		"10.0.0.1":    true,
		"192.168.1.1": true,
		"100.64.0.1":  false, // CGNAT
		"169.254.1.1": false, // link-local
		"224.0.0.1":   false, // multicast
		"240.0.0.1":   false, // reserved
	}
	for ip, want := range cases {
		d := p.Check(batteryTarget("", ip), OpLoadTest, now)
		if d.Allowed != want {
			t.Errorf("%s: allowed = %v, want %v (reason %q)", ip, d.Allowed, want, d.Reason)
		}
	}
	if d := p.Check(batteryTarget("", "169.254.169.254"), OpLoadTest, now); d.Allowed {
		t.Errorf("metadata target allowed with allow_private: %q", d.Reason)
	}
}

// TestStrictModeStillHonorsRules: strict mode changes the default, not the
// allow-list - a named or wildcard rule still authorizes its target.
func TestStrictModeStillHonorsRules(t *testing.T) {
	now := time.Now()
	priv := batteryTarget("", "10.0.0.5")

	p := Policy{Mode: ModeStrict, Rules: []Rule{{Pattern: "10.0.0.5"}}}
	if d := p.Check(priv, OpLoadTest, now); !d.Allowed {
		t.Errorf("strict mode ignored a named rule: %q", d.Reason)
	}

	p = Policy{Mode: ModeStrict, Rules: []Rule{{Pattern: "10.0.0.0/8"}}}
	if d := p.Check(priv, OpLoadTest, now); !d.Allowed {
		t.Errorf("strict mode ignored a CIDR rule: %q", d.Reason)
	}

	p = Policy{Mode: ModeStrict}
	if d := p.Check(priv, OpLoadTest, now); d.Allowed || !strings.Contains(d.Reason, "strict policy") {
		t.Errorf("strict mode allowed an unlisted target: %+v", d)
	}
}
