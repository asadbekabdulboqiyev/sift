package compliance

// global_profiles_test.go - the data-driven registry and the global banking
// profiles (DORA, SWIFT CSP, OWASP API Top 10, ISO 27001).

import (
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
)

// knownStages are the audit stages the autopilot can actually run. A profile
// that references anything else could never pass.
var knownStages = map[string]bool{
	"bas": true, "bola": true, "bizlogic": true, "graphql": true, "dlp": true, "load": true,
}

// knownPrefixFamilies are the finding ID families Sift emits. A prefix must be
// a family itself or extend one ("SURFACE-COOKIE-" extends "SURFACE-").
var knownPrefixFamilies = []string{"ADV-", "BOLA-", "DLP-", "GQL-", "LOAD-", "RACE-", "SURFACE-", "TLS-", "WS-"}

// TestProfilesLoad verifies every embedded YAML profile parses into a usable
// registry entry: a name, unique control ids and evidence references that can
// actually match something Sift emits.
func TestProfilesLoad(t *testing.T) {
	ids := Supported()
	if len(ids) < 6 {
		t.Fatalf("only %d profiles loaded: %v", len(ids), ids)
	}
	for _, id := range ids {
		p, ok := Lookup(id)
		if !ok {
			t.Fatalf("Supported() lists %q but Lookup fails", id)
		}
		if strings.TrimSpace(p.Name) == "" || len(p.Controls) == 0 {
			t.Fatalf("%s: empty name or controls", id)
		}
		seen := map[string]bool{}
		for _, c := range p.Controls {
			if seen[c.ID] {
				t.Errorf("%s: duplicate control id %q", id, c.ID)
			}
			seen[c.ID] = true
			for _, w := range c.CWEs {
				n := strings.TrimPrefix(strings.ToUpper(w), "CWE-")
				if _, err := strconv.Atoi(n); err != nil {
					t.Errorf("%s/%s: CWE %q is not a number", id, c.ID, w)
				}
			}
			for _, pre := range c.Prefixes {
				ok := false
				for _, fam := range knownPrefixFamilies {
					if strings.HasPrefix(strings.ToUpper(pre), fam) && strings.HasSuffix(pre, "-") {
						ok = true
						break
					}
				}
				if !ok {
					t.Errorf("%s/%s: prefix %q is not a known finding family", id, c.ID, pre)
				}
			}
			for _, st := range c.Stages {
				if !knownStages[st] {
					t.Errorf("%s/%s: stage %q is not an audit stage", id, c.ID, st)
				}
			}
		}
	}
}

// TestGlobalProfilesComputeStatuses pins PASS / FAIL / NOT_TESTED for the new
// profiles: a clean run of the evidencing stages passes, a matching finding
// fails, and a control no stage can prove is never upgraded.
func TestGlobalProfilesComputeStatuses(t *testing.T) {
	allStages := []string{"bas", "bola", "bizlogic", "graphql", "dlp", "load"}
	bolaFinding := []certificate.Finding{{ID: "BOLA-IDOR", Severity: "high", CWE: "CWE-639"}}
	loadFinding := []certificate.Finding{{ID: "LOAD-ERROR-RATE", Severity: "high"}}

	cases := []struct {
		name     string
		profile  string
		control  string
		findings []certificate.Finding
		stages   []string
		want     string
	}{
		{"dora access control fails on BOLA", "dora", "Art. 9 access", bolaFinding, allStages, "FAIL"},
		{"dora testing programme passes", "dora", "Art. 24", nil, allStages, "PASS"},
		{"dora governance is never upgraded", "dora", "Art. 5-6", nil, allStages, "NOT_TESTED"},
		{"dora TLPT needs an independent tester", "dora", "Art. 26", nil, allStages, "NOT_TESTED"},
		{"swift pentest passes", "swift-csp", "7.3A", nil, allStages, "PASS"},
		{"swift updates pass when the bas stage ran", "swift-csp", "2.7A", nil, allStages, "PASS"},
		{"swift updates are not tested without bas", "swift-csp", "2.7A", nil, []string{"bola"}, "NOT_TESTED"},
		{"swift auth fails on a cookie finding", "swift-csp", "4.1",
			[]certificate.Finding{{ID: "SURFACE-COOKIE-Secure", Severity: "medium", CWE: "CWE-614"}}, allStages, "FAIL"},
		{"swift zone segregation is never upgraded", "swift-csp", "1.1", nil, allStages, "NOT_TESTED"},
		{"owasp API1 passes on a clean BOLA stage", "owasp-api-top10", "API1:2023", nil, allStages, "PASS"},
		{"owasp API4 fails on a load finding", "owasp-api-top10", "API4:2023", loadFinding, allStages, "FAIL"},
		{"owasp API5 has no evidencing stage", "owasp-api-top10", "API5:2023", nil, allStages, "NOT_TESTED"},
		{"iso acceptance testing passes", "iso27001", "A.8.29", nil, allStages, "PASS"},
		{"iso cryptography has no evidencing stage", "iso27001", "A.8.24", nil, allStages, "NOT_TESTED"},
		{"iso access control fails on BOLA", "iso27001", "A.5.15", bolaFinding, allStages, "FAIL"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rows, err := Map(tc.profile, tc.findings, tc.stages)
			if err != nil {
				t.Fatal(err)
			}
			if got := row(t, rows, tc.control).Status; got != tc.want {
				t.Errorf("%s/%s = %s, want %s", tc.profile, tc.control, got, tc.want)
			}
		})
	}
}

func TestParseList(t *testing.T) {
	got := ParseList(" PCI-DSS, dora ,,owasp-api-top10,pci-dss ")
	want := []string{"pci-dss", "dora", "owasp-api-top10"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseList = %v, want %v", got, want)
	}
	if got := ParseList("  "); len(got) != 0 {
		t.Fatalf("ParseList of blanks = %v, want empty", got)
	}
}

func TestMapMany(t *testing.T) {
	rows, err := MapMany([]string{"pci-dss", "dora", "pci-dss"}, nil, []string{"dlp"})
	if err != nil {
		t.Fatal(err)
	}
	frameworks := map[string]int{}
	for _, r := range rows {
		frameworks[r.Framework]++
	}
	if frameworks["PCI-DSS v4.0"] != 8 {
		t.Errorf("pci-dss rows = %d, want 8 (mapped once despite the repeat)", frameworks["PCI-DSS v4.0"])
	}
	if frameworks["DORA (EU 2022/2554)"] != 11 {
		t.Errorf("dora rows = %d, want 11", frameworks["DORA (EU 2022/2554)"])
	}
	if _, err := MapMany([]string{"pci-dss", "nope"}, nil, nil); err == nil {
		t.Fatal("an unknown profile in the list was accepted")
	}
	if rows, err := MapMany(nil, nil, nil); err != nil || rows != nil {
		t.Fatalf("MapMany(nil) = %v, %v; want nil, nil", rows, err)
	}
}
