package config

import (
	"context"
	"errors"
	"testing"
)

type fakeBytesResolver struct {
	vals  map[string]string
	calls []string
	fail  string
}

func (f *fakeBytesResolver) ResolveBytes(_ context.Context, ref string) ([]byte, error) {
	f.calls = append(f.calls, ref)
	if ref == f.fail {
		return nil, errors.New("resolver refused " + ref)
	}
	v, ok := f.vals[ref]
	if !ok {
		return nil, errors.New("no such ref " + ref)
	}
	return []byte(v), nil
}

func TestScenarioHasSecretRefs(t *testing.T) {
	if ScenarioHasSecretRefs(nil) {
		t.Fatal("nil scenario reports refs")
	}
	plain := &Scenario{Steps: []Step{{URL: "http://x", Headers: map[string]string{"A": "b"}}}}
	if ScenarioHasSecretRefs(plain) {
		t.Fatal("plain scenario reports refs")
	}
	cases := []*Scenario{
		{BaseURL: "http://${vault://secret/x#y}"},
		{Variables: map[string]string{"v": "env://TOKEN"}},
		{Steps: []Step{{URL: "http://x", Body: "${vault://secret/x#y}"}}},
		{Steps: []Step{{Headers: map[string]string{"Authorization": "Bearer ${vault://secret/x#y}"}}}},
		{Steps: []Step{{Steps: []Step{{URL: "env://HOST"}}}}},
	}
	for i, sc := range cases {
		if !ScenarioHasSecretRefs(sc) {
			t.Errorf("case %d: refs not detected", i)
		}
	}
}

func TestResolveScenarioSecrets(t *testing.T) {
	sc := &Scenario{
		BaseURL:   "https://${env://HOST}",
		Variables: map[string]string{"token": "${vault://secret/lt#token}", "plain": "keep"},
		Steps: []Step{
			{
				Name:    "login",
				URL:     "https://${env://HOST}/login",
				Body:    `{"password":"${vault://secret/lt#password}"}`,
				Headers: map[string]string{"Authorization": "Bearer ${vault://secret/lt#token}", "X-Id": "static"},
			},
			{
				Name:  "nested",
				Steps: []Step{{URL: "${vault://secret/lt#url}"}},
			},
		},
	}
	r := &fakeBytesResolver{vals: map[string]string{
		"env://HOST":                 "api.example.com",
		"vault://secret/lt#token":    "tok",
		"vault://secret/lt#password": "pw",
		"vault://secret/lt#url":      "https://api.example.com/next",
	}}
	if err := ResolveScenarioSecrets(context.Background(), sc, r); err != nil {
		t.Fatalf("ResolveScenarioSecrets: %v", err)
	}
	if sc.BaseURL != "https://api.example.com" {
		t.Errorf("BaseURL = %q", sc.BaseURL)
	}
	if sc.Variables["token"] != "tok" || sc.Variables["plain"] != "keep" {
		t.Errorf("Variables = %v", sc.Variables)
	}
	if got := sc.Steps[0].Headers["Authorization"]; got != "Bearer tok" {
		t.Errorf("Authorization = %q", got)
	}
	if got := sc.Steps[0].Headers["X-Id"]; got != "static" {
		t.Errorf("X-Id = %q", got)
	}
	if got := sc.Steps[0].Body; got != `{"password":"pw"}` {
		t.Errorf("Body = %q", got)
	}
	if got := sc.Steps[1].Steps[0].URL; got != "https://api.example.com/next" {
		t.Errorf("nested URL = %q", got)
	}
	if len(r.calls) != 6 {
		t.Errorf("resolver calls = %d (%v), want 6", len(r.calls), r.calls)
	}
}

func TestResolveScenarioSecretsErrors(t *testing.T) {
	// No refs: no resolver needed.
	if err := ResolveScenarioSecrets(context.Background(), &Scenario{Steps: []Step{{URL: "http://x"}}}, nil); err != nil {
		t.Fatalf("plain scenario: %v", err)
	}
	// Refs but no resolver: fail closed.
	sc := &Scenario{Steps: []Step{{URL: "env://HOST"}}}
	if err := ResolveScenarioSecrets(context.Background(), sc, nil); err == nil {
		t.Fatal("refs without a resolver succeeded")
	}
	// Resolver failure is wrapped with the location.
	sc2 := &Scenario{Steps: []Step{{Name: "s1", Headers: map[string]string{"H": "${vault://secret/x#y}"}}}}
	r := &fakeBytesResolver{fail: "vault://secret/x#y"}
	if err := ResolveScenarioSecrets(context.Background(), sc2, r); err == nil {
		t.Fatal("resolver failure was swallowed")
	} else if got := err.Error(); got != `config: step "s1" header "H": resolver refused vault://secret/x#y` {
		t.Fatalf("error = %q", got)
	}
}
