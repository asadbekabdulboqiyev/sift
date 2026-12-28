package main

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/remediate"
)

// The three report shapes `sift remediate` accepts.
const pentestFixture = `{
  "target": "https://bank.example",
  "vulns": [
    {"id": "BOLA-1", "severity": "high", "title": "BOLA: another user's account is readable", "category": "access-control", "evidence": "user A read user B's balance", "cwe": "CWE-639"},
    {"id": "RACE-1", "severity": "critical", "title": "Double-spend race on transfer", "description": "two concurrent spends both succeeded"}
  ]
}`

const certificateFixture = `{
  "version": "ss-cert/v6",
  "assessment": {
    "findings": [
      {"id": "DLP-PAN", "severity": "high", "title": "Sensitive banking data exposed: pan", "evidence": "matched 4111 **** **** 1111", "cwe": "CWE-200"}
    ]
  }
}`

func TestParseRemediationFindings(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want int
	}{
		{"pentest", pentestFixture, 2},
		{"certificate", certificateFixture, 1},
		{"bare array", `[{"title": "GraphQL batching enabled"}]`, 1},
		{"empty object", `{}`, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := parseRemediationFindings([]byte(c.in))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if len(got) != c.want {
				t.Fatalf("findings = %d, want %d", len(got), c.want)
			}
		})
	}
	if _, err := parseRemediationFindings([]byte(`not json`)); err == nil {
		t.Fatal("invalid JSON was accepted")
	}
}

func TestPlaybooksForClassifiesRealFindings(t *testing.T) {
	cases := []struct {
		f    remediationInput
		want remediate.Category
	}{
		{remediationInput{Title: "BOLA: another user's account is readable"}, remediate.CategoryBOLA},
		{remediationInput{Title: "Double-spend race on transfer"}, remediate.CategoryRace},
		{remediationInput{Title: "GraphQL batching alias overloading"}, remediate.CategoryGraphQL},
		{remediationInput{Title: "Sensitive banking data exposed", Evidence: "PAN 4111 **** **** 1111"}, remediate.CategoryDLP},
		{remediationInput{Title: "JWT accepts alg:none"}, remediate.CategoryJWT},
		{remediationInput{Title: "SQL injection in search"}, remediate.CategoryInjection},
		{remediationInput{Title: "SOAP WSDL disclosure"}, remediate.CategorySOAP},
		{remediationInput{Title: "Missing security header: HSTS"}, remediate.CategoryHeaders},
	}
	for _, c := range cases {
		pbs := playbooksFor(c.f)
		if len(pbs) == 0 {
			t.Fatalf("%q: no playbook", c.f.Title)
		}
		found := false
		for _, pb := range pbs {
			if pb.Category == c.want {
				found = true
			}
		}
		if !found {
			t.Fatalf("%q: category %s missing from %v", c.f.Title, c.want, pbs)
		}
	}
	if pbs := playbooksFor(remediationInput{Title: "something entirely unrelated"}); len(pbs) != 0 {
		t.Fatalf("unknown finding mapped to %v", pbs)
	}
}

func TestRemediateReportRendersAndFilters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pentest.json")
	if err := os.WriteFile(path, []byte(pentestFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := remediateReport(path, "", &out); err != nil {
		t.Fatalf("remediate: %v", err)
	}
	text := out.String()
	if !strings.Contains(text, "Sift remediate") || !strings.Contains(text, "2 finding(s)") {
		t.Fatalf("missing header:\n%s", text)
	}
	for _, lang := range []string{"SHIELD", "NGINX", "ENVOY", "GO", "JAVA", "NODE", "PYTHON"} {
		if !strings.Contains(text, "--- "+lang+" ") {
			t.Fatalf("language %s missing from the full output", lang)
		}
	}

	var java bytes.Buffer
	if err := remediateReport(path, remediate.LangJava, &java); err != nil {
		t.Fatalf("remediate java: %v", err)
	}
	jtext := java.String()
	if !strings.Contains(jtext, "--- JAVA ") {
		t.Fatalf("java filter lost the Java patch:\n%s", jtext)
	}
	if strings.Contains(jtext, "--- GO ") || strings.Contains(jtext, "--- PYTHON ") {
		t.Fatalf("java filter leaked another language:\n%s", jtext)
	}

	if err := remediateReport(path, "ruby", &out); err == nil {
		t.Fatal("unknown --lang was accepted")
	}
}

func TestRemediateReportNoFindings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.json")
	if err := os.WriteFile(path, []byte(`{"vulns": []}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := remediateReport(path, "", &out); err != nil {
		t.Fatalf("remediate: %v", err)
	}
	if !strings.Contains(out.String(), "No findings found") {
		t.Fatalf("output = %q", out.String())
	}
}

func TestParseRemediateArgs(t *testing.T) {
	cases := []struct {
		name string
		args []string
		path string
		lang remediate.Lang
		err  bool
	}{
		{"path only", []string{"r.json"}, "r.json", "", false},
		{"flag before", []string{"--lang", "java", "r.json"}, "r.json", remediate.LangJava, false},
		{"flag after", []string{"r.json", "--lang", "go"}, "r.json", remediate.LangGo, false},
		{"equals form", []string{"r.json", "--lang=node"}, "r.json", remediate.LangNode, false},
		{"missing path", []string{"--lang", "go"}, "", "", true},
		{"two paths", []string{"a.json", "b.json"}, "", "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			path, lang, err := parseRemediateArgs(c.args)
			if c.err {
				if err == nil {
					t.Fatal("expected an error")
				}
				return
			}
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if path != c.path || lang != c.lang {
				t.Fatalf("got (%q, %q), want (%q, %q)", path, lang, c.path, c.lang)
			}
		})
	}
	if _, _, err := parseRemediateArgs([]string{"--help"}); err != flag.ErrHelp {
		t.Fatalf("--help err = %v, want flag.ErrHelp", err)
	}
}
