package awsv4

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestURIEncode(t *testing.T) {
	cases := map[string]string{
		"abcXYZ019-._~": "abcXYZ019-._~",
		"a b":           "a%20b",
		"a/b":           "a%2Fb",
		"ü":             "%C3%BC",
		"a=b&c":         "a%3Db%26c",
	}
	for in, want := range cases {
		if got := uriEncode(in); got != want {
			t.Errorf("uriEncode(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCanonicalQuery(t *testing.T) {
	q := url.Values{}
	q.Add("b", "2")
	q.Add("a", "z")
	q.Add("a", "1")
	q.Add("empty", "")
	if got, want := canonicalQuery(q), "a=1&a=z&b=2&empty="; got != want {
		t.Fatalf("canonicalQuery = %q, want %q", got, want)
	}
	if got := canonicalQuery(url.Values{}); got != "" {
		t.Fatalf("empty query = %q", got)
	}
}

func TestSignAddsHeadersAndIsDeterministic(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	cfg := Config{Region: "eu-central-1", Service: "kms", AccessKey: "AKIDEXAMPLE", SecretKey: "secret", Now: func() time.Time { return now }}

	req, err := http.NewRequest(http.MethodPost, "https://kms.eu-central-1.amazonaws.com/", strings.NewReader("body"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "TrentService.Sign")
	if err := Sign(req, []byte("body"), cfg); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	auth := req.Header.Get("Authorization")
	for _, want := range []string{
		"AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261218/eu-central-1/kms/aws4_request",
		"SignedHeaders=content-type;host;x-amz-date;x-amz-target",
		"Signature=",
	} {
		if !strings.Contains(auth, want) {
			t.Fatalf("Authorization %q does not contain %q", auth, want)
		}
	}
	if got := req.Header.Get("X-Amz-Date"); got != "20261218T100000Z" {
		t.Fatalf("X-Amz-Date = %q", got)
	}

	// Same request, same clock, same signature.
	req2, _ := http.NewRequest(http.MethodPost, "https://kms.eu-central-1.amazonaws.com/", strings.NewReader("body"))
	req2.Header = req.Header.Clone()
	req2.Header.Del("Authorization")
	if err := Sign(req2, []byte("body"), cfg); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if req2.Header.Get("Authorization") != auth {
		t.Fatal("Signing the same request twice gave different signatures")
	}

	// A different body changes the signature.
	req3, _ := http.NewRequest(http.MethodPost, "https://kms.eu-central-1.amazonaws.com/", strings.NewReader("other"))
	req3.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req3.Header.Set("X-Amz-Target", "TrentService.Sign")
	if err := Sign(req3, []byte("other"), cfg); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if req3.Header.Get("Authorization") == auth {
		t.Fatal("A different payload produced the same signature")
	}
}

func TestSignSessionTokenAndQuery(t *testing.T) {
	cfg := Config{Region: "us-east-1", Service: "s3", AccessKey: "a", SecretKey: "s", SessionToken: "tok"}
	req, _ := http.NewRequest(http.MethodGet, "https://s3.example/bucket/key?list-type=2&prefix=a%20b", nil)
	if err := Sign(req, nil, cfg); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if req.Header.Get("X-Amz-Security-Token") != "tok" {
		t.Fatal("session token header not set")
	}
	if !strings.Contains(req.Header.Get("Authorization"), "x-amz-security-token") {
		t.Fatal("session token not signed")
	}
}

func TestSignFailsClosed(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "https://example/", nil)
	cases := []Config{
		{Service: "kms", AccessKey: "a", SecretKey: "s"},
		{Region: "r", AccessKey: "a", SecretKey: "s"},
		{Region: "r", Service: "kms"},
	}
	for i, c := range cases {
		if err := Sign(req, nil, c); err == nil {
			t.Fatalf("case %d: incomplete config signed", i)
		}
	}
	if err := Sign(nil, nil, Config{Region: "r", Service: "kms", AccessKey: "a", SecretKey: "s"}); err == nil {
		t.Fatal("nil request signed")
	}

	cfg := Config{Region: "r", Service: "kms", AccessKey: "AKID", SecretKey: "super-secret"}
	if err := Sign(req, nil, cfg); err != nil {
		t.Fatalf("valid config failed: %v", err)
	}
	// Validation errors never echo credentials.
	bad := Config{Region: "r", Service: "kms", AccessKey: "AKID"}
	if err := Sign(req, nil, bad); err == nil || strings.Contains(err.Error(), "AKID") {
		t.Fatalf("validation error = %v, must not echo the access key", err)
	}
}

func TestSHA256Hex(t *testing.T) {
	if got := SHA256Hex([]byte("abc")); got != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("SHA256Hex = %q", got)
	}
}
