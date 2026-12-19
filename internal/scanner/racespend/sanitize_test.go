package racespend

import (
	"strings"
	"testing"
)

func TestSanitizeHeaders(t *testing.T) {
	in := map[string]string{
		"Authorization": "Bearer secret-token-value-abcdefghijklmnopqrstuvwxyz",
		"Cookie":        "session=abc123",
		"X-Request-Id":  "req-1",
		"X-Api-Key":     "plainsecret",
	}
	out := SanitizeHeaders(in)
	if out["Authorization"] != "[REDACTED]" {
		t.Fatalf("authorization not redacted: %v", out["Authorization"])
	}
	if out["Cookie"] != "[REDACTED]" {
		t.Fatalf("cookie not redacted: %v", out["Cookie"])
	}
	if out["X-Api-Key"] != "[REDACTED]" {
		t.Fatalf("x-api-key not redacted: %v", out["X-Api-Key"])
	}
	if out["X-Request-Id"] != "req-1" {
		t.Fatalf("x-request-id changed: %v", out["X-Request-Id"])
	}
	// original not mutated
	if in["Authorization"] != "Bearer secret-token-value-abcdefghijklmnopqrstuvwxyz" {
		t.Fatalf("input mutated")
	}
}

func TestSanitizeText(t *testing.T) {
	cases := []struct {
		name string
		in   string
		bad  string
	}{
		{name: "bearer", in: "Authorization: Bearer abcdefghijklmnopqrstuvwxyz", bad: "abcdefghijklmnopqrstuvwxyz"},
		{name: "json secret", in: `{"access_token":"secret123","ok":true}`, bad: "secret123"},
		{name: "jwt", in: "token=eyJaaaaabbbbb.eyJcccccddddd.eeeeefffffggggg", bad: "eyJaaaaabbbbb"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := SanitizeText(tc.in)
			if strings.Contains(out, tc.bad) {
				t.Fatalf("secret leaked: in=%q out=%q", tc.in, out)
			}
			if !strings.Contains(out, "[REDACTED]") {
				t.Fatalf("expected redaction marker: %q", out)
			}
		})
	}
}

func TestSanitizeBodyExcerpt(t *testing.T) {
	body := []byte("{\"token\":\"supersecret\",\"balance\":10}\n")
	out := sanitizeBodyExcerpt(body, 512)
	if strings.Contains(out, "supersecret") {
		t.Fatalf("token leaked: %q", out)
	}
	if !strings.Contains(out, "balance") {
		t.Fatalf("non-secret field lost: %q", out)
	}
}

func TestSanitizeHeadersNil(t *testing.T) {
	if got := SanitizeHeaders(nil); got != nil {
		t.Fatalf("expected nil, got %v", got)
	}
	if got := SanitizeHeaders(map[string]string{}); got != nil {
		t.Fatalf("expected nil, got %v", got)
	}
}
