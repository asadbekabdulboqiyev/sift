package authz

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

// TestPermissionSetCheckScopesResourceAndOrg pins audit P5: a grant for one
// resource must never satisfy a check for another, and org scoping is
// symmetric (global perms grant any org on their resource; org perms grant
// only that org).

func TestPermissionSetCheckScopesResourceAndOrg(t *testing.T) {
	ps := PermissionSet{}
	ps.Add(Permission{Operation: OpCertIssue, Resource: "certificate", OrgID: "acme"})

	if !ps.Check(OpCertIssue, "certificate", "acme") {
		t.Error("exact resource+org should grant")
	}
	if ps.Check(OpCertIssue, "scan", "acme") {
		t.Error("cross-resource grant: cert permission satisfied a scan check")
	}
	if ps.Check(OpCertIssue, "certificate", "other") {
		t.Error("cross-org grant: acme permission satisfied another org")
	}
	if ps.Check(OpCertIssue, "certificate", "") {
		t.Error("org-scoped permission granted a global (empty-org) caller")
	}
	if ps.Check(OpScan, "certificate", "acme") {
		t.Error("cross-operation grant")
	}
}

func TestPermissionSetCheckWildcardAndGlobal(t *testing.T) {
	ps := PermissionSet{}
	ps.Add(Permission{Operation: OpCertIssue, Resource: "*", OrgID: "acme"})
	if !ps.Check(OpCertIssue, "anything", "acme") {
		t.Error("wildcard resource permission should grant any resource for its org")
	}
	if ps.Check(OpCertIssue, "anything", "other") {
		t.Error("wildcard permission leaked across orgs")
	}

	global := PermissionSet{}
	global.Add(Permission{Operation: OpCertIssue, Resource: "certificate"}) // OrgID "" = global
	if !global.Check(OpCertIssue, "certificate", "acme") {
		t.Error("global permission should grant an org caller on its resource")
	}
	if !global.Check(OpCertIssue, "certificate", "") {
		t.Error("global permission should grant a global caller")
	}
	if global.Check(OpCertIssue, "scan", "acme") {
		t.Error("global permission leaked across resources")
	}
}

// TestAddEnvRulesLogsInjection pins audit P7: every environment-injected
// allow rule must appear in the process log with its pattern, so env-based
// authorization is auditable even though it never appears in argv.
func TestAddEnvRulesLogsInjection(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	defer slog.SetDefault(prev)

	p := DefaultPolicy()
	if err := p.AddEnvRules("staging.internal,10.0.0.0/8@2030-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"environment allow rule injected", "staging.internal", "10.0.0.0/8", "SIFT_ALLOW", "2030-01-01T00:00:00Z"} {
		if !strings.Contains(out, want) {
			t.Errorf("startup log missing %q; got %q", want, out)
		}
	}
	if len(p.Rules) == 0 {
		t.Fatal("no rules were added")
	}
}
