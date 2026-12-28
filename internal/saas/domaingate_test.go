package saas

import "testing"

func TestTokenIsDeterministicAndBound(t *testing.T) {
	a := Token("tenant-1", "bank.uz", "s3cret")
	if a != Token("tenant-1", "bank.uz", "s3cret") {
		t.Fatal("token is not deterministic")
	}
	// The URL form and the DNS form are the same domain.
	if a != Token("tenant-1", "https://BANK.uz./path", "s3cret") {
		t.Fatal("domain normalization differs between URL and DNS forms")
	}
	if a == Token("tenant-2", "bank.uz", "s3cret") {
		t.Fatal("token is not tenant-bound")
	}
	if a == Token("tenant-1", "other.uz", "s3cret") {
		t.Fatal("token is not domain-bound")
	}
	if a == Token("tenant-1", "bank.uz", "other-secret") {
		t.Fatal("token ignores the secret")
	}
}

func TestParseTXT(t *testing.T) {
	tok := Token("t", "bank.uz", "s")
	records := []string{"v=spf1 -all", `"` + TXTRecord(tok) + `"`, "unrelated=1"}
	got, ok := ParseTXT(records)
	if !ok || got != tok {
		t.Fatalf("ParseTXT = %q,%v want %q", got, ok, tok)
	}
	if _, ok := ParseTXT([]string{"v=spf1 -all"}); ok {
		t.Fatal("a domain without the proof verified")
	}
	if _, ok := ParseTXT([]string{TXTPrefix + "sift1-short"}); ok {
		t.Fatal("a malformed token verified")
	}
	if _, ok := ParseTXT([]string{TXTPrefix + "sift1-zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"}); ok {
		t.Fatal("a non-hex token verified")
	}
}

func TestParseWellKnown(t *testing.T) {
	tok := Token("t", "bank.uz", "s")
	for _, body := range []string{tok, TXTRecord(tok), "  " + tok + "\n"} {
		if got, ok := ParseWellKnown([]byte(body)); !ok || got != tok {
			t.Fatalf("ParseWellKnown(%q) = %q,%v", body, got, ok)
		}
	}
	if _, ok := ParseWellKnown([]byte("nope")); ok {
		t.Fatal("garbage verified")
	}
}

func TestVerify(t *testing.T) {
	tok := Token("t", "bank.uz", "s")
	if !Verify(tok, tok) || !Verify(" "+tok+" ", tok) {
		t.Fatal("an equal token did not verify")
	}
	if Verify(tok, tok+"x") || Verify("", tok) {
		t.Fatal("a different token verified")
	}
}
