package urlcheck

import (
	"path/filepath"
	"testing"
)

func TestBulkASCII(t *testing.T) {
	t.Run("ascii_1", func(t *testing.T) {
		if !isASCII("a") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_2", func(t *testing.T) {
		if !isASCII("b") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_3", func(t *testing.T) {
		if !isASCII("z") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_4", func(t *testing.T) {
		if !isASCII("A") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_5", func(t *testing.T) {
		if !isASCII("Z") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_6", func(t *testing.T) {
		if !isASCII("0") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_7", func(t *testing.T) {
		if !isASCII("9") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_8", func(t *testing.T) {
		if !isASCII("-") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_9", func(t *testing.T) {
		if !isASCII(".") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_10", func(t *testing.T) {
		if !isASCII("_") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_11", func(t *testing.T) {
		if !isASCII("/") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_12", func(t *testing.T) {
		if !isASCII("?") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_13", func(t *testing.T) {
		if !isASCII("=") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_14", func(t *testing.T) {
		if !isASCII("&") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_15", func(t *testing.T) {
		if !isASCII(":") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_16", func(t *testing.T) {
		if !isASCII("@") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_17", func(t *testing.T) {
		if !isASCII("example.com") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_18", func(t *testing.T) {
		if !isASCII("sub.domain.co.uk") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_19", func(t *testing.T) {
		if !isASCII("a1-b2.c3") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_20", func(t *testing.T) {
		if !isASCII("localhost") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_21", func(t *testing.T) {
		if !isASCII("127.0.0.1") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_22", func(t *testing.T) {
		if !isASCII("HTTPS://EXAMPLE.COM") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_23", func(t *testing.T) {
		if !isASCII("foo_bar") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_24", func(t *testing.T) {
		if !isASCII("hello") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_25", func(t *testing.T) {
		if !isASCII("world") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_26", func(t *testing.T) {
		if !isASCII("test123") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_27", func(t *testing.T) {
		if !isASCII("abc-def") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_28", func(t *testing.T) {
		if !isASCII("ok") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_29", func(t *testing.T) {
		if !isASCII("simple") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_30", func(t *testing.T) {
		if !isASCII("domain.io") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_31", func(t *testing.T) {
		if !isASCII("api.service.dev") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_32", func(t *testing.T) {
		if !isASCII("cdn.example.org") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_33", func(t *testing.T) {
		if !isASCII("x.y") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_34", func(t *testing.T) {
		if !isASCII("short") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_35", func(t *testing.T) {
		if !isASCII("long-domain-name-example.com") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_36", func(t *testing.T) {
		if !isASCII("numbers123456") {
			t.Fatal("want ascii")
		}
	})
	t.Run("ascii_37", func(t *testing.T) {
		if !isASCII("UPPER.lower") {
			t.Fatal("want ascii")
		}
	})
}

func TestBulkNonASCII(t *testing.T) {
	t.Run("nonascii_1", func(t *testing.T) {
		if isASCII("t\u00e9st") {
			t.Fatal("want non-ascii")
		}
	})
	t.Run("nonascii_2", func(t *testing.T) {
		if isASCII("caf\u00e9") {
			t.Fatal("want non-ascii")
		}
	})
	t.Run("nonascii_3", func(t *testing.T) {
		if isASCII("\u043f\u0440\u0438\u043c\u0435\u0440") {
			t.Fatal("want non-ascii")
		}
	})
	t.Run("nonascii_4", func(t *testing.T) {
		if isASCII("\u00fcber") {
			t.Fatal("want non-ascii")
		}
	})
	t.Run("nonascii_5", func(t *testing.T) {
		if isASCII("ma\u00f1ana") {
			t.Fatal("want non-ascii")
		}
	})
	t.Run("nonascii_6", func(t *testing.T) {
		if isASCII("fa\u00e7ade") {
			t.Fatal("want non-ascii")
		}
	})
	t.Run("nonascii_7", func(t *testing.T) {
		if isASCII("na\u00efve") {
			t.Fatal("want non-ascii")
		}
	})
	t.Run("nonascii_8", func(t *testing.T) {
		if isASCII("gr\u00fc\u00df") {
			t.Fatal("want non-ascii")
		}
	})
	t.Run("nonascii_9", func(t *testing.T) {
		if isASCII("\u0645\u0631\u062d\u0628\u0627") {
			t.Fatal("want non-ascii")
		}
	})
	t.Run("nonascii_10", func(t *testing.T) {
		if isASCII("\u05e9\u05dc\u05d5\u05dd") {
			t.Fatal("want non-ascii")
		}
	})
	t.Run("nonascii_11", func(t *testing.T) {
		if isASCII("\u0939\u093f\u0928\u094d\u0926\u0940") {
			t.Fatal("want non-ascii")
		}
	})
	t.Run("nonascii_12", func(t *testing.T) {
		if isASCII("\u0e44\u0e17\u0e22") {
			t.Fatal("want non-ascii")
		}
	})
	t.Run("nonascii_13", func(t *testing.T) {
		if isASCII("gr\u00f8n") {
			t.Fatal("want non-ascii")
		}
	})
	t.Run("nonascii_14", func(t *testing.T) {
		if isASCII("stra\u00dfe") {
			t.Fatal("want non-ascii")
		}
	})
	t.Run("nonascii_15", func(t *testing.T) {
		if isASCII("k\u00f6ln") {
			t.Fatal("want non-ascii")
		}
	})
	t.Run("nonascii_16", func(t *testing.T) {
		if isASCII("ni\u00f1o") {
			t.Fatal("want non-ascii")
		}
	})
	t.Run("nonascii_17", func(t *testing.T) {
		if isASCII("se\u00f1or") {
			t.Fatal("want non-ascii")
		}
	})
	t.Run("nonascii_18", func(t *testing.T) {
		if isASCII("portugu\u00eas") {
			t.Fatal("want non-ascii")
		}
	})
	t.Run("nonascii_19", func(t *testing.T) {
		if isASCII("fran\u00e7ais") {
			t.Fatal("want non-ascii")
		}
	})
	t.Run("nonascii_20", func(t *testing.T) {
		if isASCII("\u00fcberfall") {
			t.Fatal("want non-ascii")
		}
	})
}

func TestBulkLevenshtein(t *testing.T) {
	t.Run("lev_1", func(t *testing.T) {
		if got := levenshtein("a", "a"); got != 0 {
			t.Fatalf("got %d want 0", got)
		}
	})
	t.Run("lev_2", func(t *testing.T) {
		if got := levenshtein("ab", "ab"); got != 0 {
			t.Fatalf("got %d want 0", got)
		}
	})
	t.Run("lev_3", func(t *testing.T) {
		if got := levenshtein("abc", "abc"); got != 0 {
			t.Fatalf("got %d want 0", got)
		}
	})
	t.Run("lev_4", func(t *testing.T) {
		if got := levenshtein("test", "test"); got != 0 {
			t.Fatalf("got %d want 0", got)
		}
	})
	t.Run("lev_5", func(t *testing.T) {
		if got := levenshtein("hello", "hello"); got != 0 {
			t.Fatalf("got %d want 0", got)
		}
	})
	t.Run("lev_6", func(t *testing.T) {
		if got := levenshtein("a", "b"); got != 1 {
			t.Fatalf("got %d want 1", got)
		}
	})
	t.Run("lev_7", func(t *testing.T) {
		if got := levenshtein("ab", "ac"); got != 1 {
			t.Fatalf("got %d want 1", got)
		}
	})
	t.Run("lev_8", func(t *testing.T) {
		if got := levenshtein("cat", "car"); got != 1 {
			t.Fatalf("got %d want 1", got)
		}
	})
	t.Run("lev_9", func(t *testing.T) {
		if got := levenshtein("dog", "dig"); got != 1 {
			t.Fatalf("got %d want 1", got)
		}
	})
	t.Run("lev_10", func(t *testing.T) {
		if got := levenshtein("sun", "son"); got != 1 {
			t.Fatalf("got %d want 1", got)
		}
	})
	t.Run("lev_11", func(t *testing.T) {
		if got := levenshtein("book", "back"); got != 2 {
			t.Fatalf("got %d want 2", got)
		}
	})
	t.Run("lev_12", func(t *testing.T) {
		if got := levenshtein("milk", "silk"); got != 1 {
			t.Fatalf("got %d want 1", got)
		}
	})
	t.Run("lev_13", func(t *testing.T) {
		if got := levenshtein("bank", "bunk"); got != 1 {
			t.Fatalf("got %d want 1", got)
		}
	})
	t.Run("lev_14", func(t *testing.T) {
		if got := levenshtein("road", "rod"); got != 1 {
			t.Fatalf("got %d want 1", got)
		}
	})
	t.Run("lev_15", func(t *testing.T) {
		if got := levenshtein("name", "nape"); got != 1 {
			t.Fatalf("got %d want 1", got)
		}
	})
	t.Run("lev_16", func(t *testing.T) {
		if got := levenshtein("site", "side"); got != 1 {
			t.Fatalf("got %d want 1", got)
		}
	})
	t.Run("lev_17", func(t *testing.T) {
		if got := levenshtein("file", "fill"); got != 1 {
			t.Fatalf("got %d want 1", got)
		}
	})
	t.Run("lev_18", func(t *testing.T) {
		if got := levenshtein("host", "most"); got != 1 {
			t.Fatalf("got %d want 1", got)
		}
	})
	t.Run("lev_19", func(t *testing.T) {
		if got := levenshtein("port", "part"); got != 1 {
			t.Fatalf("got %d want 1", got)
		}
	})
	t.Run("lev_20", func(t *testing.T) {
		if got := levenshtein("link", "pink"); got != 1 {
			t.Fatalf("got %d want 1", got)
		}
	})
	t.Run("lev_21", func(t *testing.T) {
		if got := levenshtein("user", "uses"); got != 1 {
			t.Fatalf("got %d want 1", got)
		}
	})
	t.Run("lev_22", func(t *testing.T) {
		if got := levenshtein("pass", "past"); got != 1 {
			t.Fatalf("got %d want 1", got)
		}
	})
	t.Run("lev_23", func(t *testing.T) {
		if got := levenshtein("mail", "main"); got != 1 {
			t.Fatalf("got %d want 1", got)
		}
	})
	t.Run("lev_24", func(t *testing.T) {
		if got := levenshtein("chat", "that"); got != 1 {
			t.Fatalf("got %d want 1", got)
		}
	})
	t.Run("lev_25", func(t *testing.T) {
		if got := levenshtein("coin", "join"); got != 1 {
			t.Fatalf("got %d want 1", got)
		}
	})
	t.Run("lev_26", func(t *testing.T) {
		if got := levenshtein("shop", "stop"); got != 1 {
			t.Fatalf("got %d want 1", got)
		}
	})
	t.Run("lev_27", func(t *testing.T) {
		if got := levenshtein("game", "gate"); got != 1 {
			t.Fatalf("got %d want 1", got)
		}
	})
	t.Run("lev_28", func(t *testing.T) {
		if got := levenshtein("note", "node"); got != 1 {
			t.Fatalf("got %d want 1", got)
		}
	})
	t.Run("lev_29", func(t *testing.T) {
		if got := levenshtein("home", "hope"); got != 1 {
			t.Fatalf("got %d want 1", got)
		}
	})
	t.Run("lev_30", func(t *testing.T) {
		if got := levenshtein("work", "word"); got != 1 {
			t.Fatalf("got %d want 1", got)
		}
	})
	t.Run("lev_31", func(t *testing.T) {
		if got := levenshtein("abcd", "abce"); got != 1 {
			t.Fatalf("got %d want 1", got)
		}
	})
	t.Run("lev_32", func(t *testing.T) {
		if got := levenshtein("abcd", "abcf"); got != 1 {
			t.Fatalf("got %d want 1", got)
		}
	})
	t.Run("lev_33", func(t *testing.T) {
		if got := levenshtein("abcd", "abzd"); got != 1 {
			t.Fatalf("got %d want 1", got)
		}
	})
	t.Run("lev_34", func(t *testing.T) {
		if got := levenshtein("abcd", "axcd"); got != 1 {
			t.Fatalf("got %d want 1", got)
		}
	})
	t.Run("lev_35", func(t *testing.T) {
		if got := levenshtein("abcd", "xbcd"); got != 1 {
			t.Fatalf("got %d want 1", got)
		}
	})
	t.Run("lev_36", func(t *testing.T) {
		if got := levenshtein("same", "same"); got != 0 {
			t.Fatalf("got %d want 0", got)
		}
	})
	t.Run("lev_37", func(t *testing.T) {
		if got := levenshtein("diff", "diff"); got != 0 {
			t.Fatalf("got %d want 0", got)
		}
	})
	t.Run("lev_38", func(t *testing.T) {
		if got := levenshtein("zero", "zero"); got != 0 {
			t.Fatalf("got %d want 0", got)
		}
	})
	t.Run("lev_39", func(t *testing.T) {
		if got := levenshtein("one", "one"); got != 0 {
			t.Fatalf("got %d want 0", got)
		}
	})
	t.Run("lev_40", func(t *testing.T) {
		if got := levenshtein("two", "two"); got != 0 {
			t.Fatalf("got %d want 0", got)
		}
	})
}

func TestBulkBrandLookalikeSafe(t *testing.T) {
	t.Run("safe_1", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("google.com"); ok {
			t.Fatalf("unexpected lookalike for google.com")
		}
	})
	t.Run("safe_2", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("www.google.com"); ok {
			t.Fatalf("unexpected lookalike for www.google.com")
		}
	})
	t.Run("safe_3", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("apple.com"); ok {
			t.Fatalf("unexpected lookalike for apple.com")
		}
	})
	t.Run("safe_4", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("microsoft.com"); ok {
			t.Fatalf("unexpected lookalike for microsoft.com")
		}
	})
	t.Run("safe_5", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("paypal.com"); ok {
			t.Fatalf("unexpected lookalike for paypal.com")
		}
	})
	t.Run("safe_6", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("amazon.com"); ok {
			t.Fatalf("unexpected lookalike for amazon.com")
		}
	})
	t.Run("safe_7", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("github.com"); ok {
			t.Fatalf("unexpected lookalike for github.com")
		}
	})
	t.Run("safe_8", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("example.com"); ok {
			t.Fatalf("unexpected lookalike for example.com")
		}
	})
	t.Run("safe_9", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("example.org"); ok {
			t.Fatalf("unexpected lookalike for example.org")
		}
	})
	t.Run("safe_10", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("test.com"); ok {
			t.Fatalf("unexpected lookalike for test.com")
		}
	})
	t.Run("safe_11", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("localhost"); ok {
			t.Fatalf("unexpected lookalike for localhost")
		}
	})
	t.Run("safe_12", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("sift.uz"); ok {
			t.Fatalf("unexpected lookalike for sift.uz")
		}
	})
	t.Run("safe_13", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("my-site.com"); ok {
			t.Fatalf("unexpected lookalike for my-site.com")
		}
	})
	t.Run("safe_14", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("service.io"); ok {
			t.Fatalf("unexpected lookalike for service.io")
		}
	})
	t.Run("safe_15", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("bank.example.com"); ok {
			t.Fatalf("unexpected lookalike for bank.example.com")
		}
	})
	t.Run("safe_16", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("mail.example.com"); ok {
			t.Fatalf("unexpected lookalike for mail.example.com")
		}
	})
	t.Run("safe_17", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("secure.example.com"); ok {
			t.Fatalf("unexpected lookalike for secure.example.com")
		}
	})
	t.Run("safe_18", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("login.example.com"); ok {
			t.Fatalf("unexpected lookalike for login.example.com")
		}
	})
	t.Run("safe_19", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("accounts.example.com"); ok {
			t.Fatalf("unexpected lookalike for accounts.example.com")
		}
	})
	t.Run("safe_20", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("shop.example.com"); ok {
			t.Fatalf("unexpected lookalike for shop.example.com")
		}
	})
	t.Run("safe_21", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("news.example.com"); ok {
			t.Fatalf("unexpected lookalike for news.example.com")
		}
	})
	t.Run("safe_22", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("blog.example.com"); ok {
			t.Fatalf("unexpected lookalike for blog.example.com")
		}
	})
	t.Run("safe_23", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("dev.example.com"); ok {
			t.Fatalf("unexpected lookalike for dev.example.com")
		}
	})
	t.Run("safe_24", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("api.example.com"); ok {
			t.Fatalf("unexpected lookalike for api.example.com")
		}
	})
	t.Run("safe_25", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("cdn.example.com"); ok {
			t.Fatalf("unexpected lookalike for cdn.example.com")
		}
	})
	t.Run("safe_26", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("static.example.com"); ok {
			t.Fatalf("unexpected lookalike for static.example.com")
		}
	})
	t.Run("safe_27", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("media.example.com"); ok {
			t.Fatalf("unexpected lookalike for media.example.com")
		}
	})
	t.Run("safe_28", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("img.example.com"); ok {
			t.Fatalf("unexpected lookalike for img.example.com")
		}
	})
	t.Run("safe_29", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("docs.example.com"); ok {
			t.Fatalf("unexpected lookalike for docs.example.com")
		}
	})
	t.Run("safe_30", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("support.example.com"); ok {
			t.Fatalf("unexpected lookalike for support.example.com")
		}
	})
	t.Run("safe_31", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("help.example.com"); ok {
			t.Fatalf("unexpected lookalike for help.example.com")
		}
	})
	t.Run("safe_32", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("status.example.com"); ok {
			t.Fatalf("unexpected lookalike for status.example.com")
		}
	})
	t.Run("safe_33", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("portal.example.com"); ok {
			t.Fatalf("unexpected lookalike for portal.example.com")
		}
	})
	t.Run("safe_34", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("app.example.com"); ok {
			t.Fatalf("unexpected lookalike for app.example.com")
		}
	})
	t.Run("safe_35", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("beta.example.com"); ok {
			t.Fatalf("unexpected lookalike for beta.example.com")
		}
	})
	t.Run("safe_36", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("stage.example.com"); ok {
			t.Fatalf("unexpected lookalike for stage.example.com")
		}
	})
	t.Run("safe_37", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("prod.example.com"); ok {
			t.Fatalf("unexpected lookalike for prod.example.com")
		}
	})
	t.Run("safe_38", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("internal.example.com"); ok {
			t.Fatalf("unexpected lookalike for internal.example.com")
		}
	})
	t.Run("safe_39", func(t *testing.T) {
		if _, _, ok := detectBrandLookalike("private.example.com"); ok {
			t.Fatalf("unexpected lookalike for private.example.com")
		}
	})
}

func TestBulkBrandLookalikeRisky(t *testing.T) {
	t.Run("risky_1", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("google-login.com")
		if !ok || b != "Google" {
			t.Fatalf("got ok=%v brand=%q want Google", ok, b)
		}
	})
	t.Run("risky_2", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("google-secure.com")
		if !ok || b != "Google" {
			t.Fatalf("got ok=%v brand=%q want Google", ok, b)
		}
	})
	t.Run("risky_3", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("secure-google.com")
		if !ok || b != "Google" {
			t.Fatalf("got ok=%v brand=%q want Google", ok, b)
		}
	})
	t.Run("risky_4", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("paypal-login.com")
		if !ok || b != "PayPal" {
			t.Fatalf("got ok=%v brand=%q want PayPal", ok, b)
		}
	})
	t.Run("risky_5", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("paypal-secure.com")
		if !ok || b != "PayPal" {
			t.Fatalf("got ok=%v brand=%q want PayPal", ok, b)
		}
	})
	t.Run("risky_6", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("secure-paypal.com")
		if !ok || b != "PayPal" {
			t.Fatalf("got ok=%v brand=%q want PayPal", ok, b)
		}
	})
	t.Run("risky_7", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("apple-login.com")
		if !ok || b != "Apple" {
			t.Fatalf("got ok=%v brand=%q want Apple", ok, b)
		}
	})
	t.Run("risky_8", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("apple-secure.com")
		if !ok || b != "Apple" {
			t.Fatalf("got ok=%v brand=%q want Apple", ok, b)
		}
	})
	t.Run("risky_9", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("secure-apple.com")
		if !ok || b != "Apple" {
			t.Fatalf("got ok=%v brand=%q want Apple", ok, b)
		}
	})
	t.Run("risky_10", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("microsoft-login.com")
		if !ok || b != "Microsoft" {
			t.Fatalf("got ok=%v brand=%q want Microsoft", ok, b)
		}
	})
	t.Run("risky_11", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("microsoft-support.com")
		if !ok || b != "Microsoft" {
			t.Fatalf("got ok=%v brand=%q want Microsoft", ok, b)
		}
	})
	t.Run("risky_12", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("secure-microsoft.com")
		if !ok || b != "Microsoft" {
			t.Fatalf("got ok=%v brand=%q want Microsoft", ok, b)
		}
	})
	t.Run("risky_13", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("amazon-login.com")
		if !ok || b != "Amazon" {
			t.Fatalf("got ok=%v brand=%q want Amazon", ok, b)
		}
	})
	t.Run("risky_14", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("amazon-secure.com")
		if !ok || b != "Amazon" {
			t.Fatalf("got ok=%v brand=%q want Amazon", ok, b)
		}
	})
	t.Run("risky_15", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("secure-amazon.com")
		if !ok || b != "Amazon" {
			t.Fatalf("got ok=%v brand=%q want Amazon", ok, b)
		}
	})
	t.Run("risky_16", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("github-login.com")
		if !ok || b != "GitHub" {
			t.Fatalf("got ok=%v brand=%q want GitHub", ok, b)
		}
	})
	t.Run("risky_17", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("github-secure.com")
		if !ok || b != "GitHub" {
			t.Fatalf("got ok=%v brand=%q want GitHub", ok, b)
		}
	})
	t.Run("risky_18", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("secure-github.com")
		if !ok || b != "GitHub" {
			t.Fatalf("got ok=%v brand=%q want GitHub", ok, b)
		}
	})
	t.Run("risky_19", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("netflix-login.com")
		if !ok || b != "Netflix" {
			t.Fatalf("got ok=%v brand=%q want Netflix", ok, b)
		}
	})
	t.Run("risky_20", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("netflix-secure.com")
		if !ok || b != "Netflix" {
			t.Fatalf("got ok=%v brand=%q want Netflix", ok, b)
		}
	})
	t.Run("risky_21", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("secure-netflix.com")
		if !ok || b != "Netflix" {
			t.Fatalf("got ok=%v brand=%q want Netflix", ok, b)
		}
	})
	t.Run("risky_22", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("instagram-login.com")
		if !ok || b != "Instagram" {
			t.Fatalf("got ok=%v brand=%q want Instagram", ok, b)
		}
	})
	t.Run("risky_23", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("instagram-secure.com")
		if !ok || b != "Instagram" {
			t.Fatalf("got ok=%v brand=%q want Instagram", ok, b)
		}
	})
	t.Run("risky_24", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("secure-instagram.com")
		if !ok || b != "Instagram" {
			t.Fatalf("got ok=%v brand=%q want Instagram", ok, b)
		}
	})
	t.Run("risky_25", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("facebook-login.com")
		if !ok || b != "Facebook" {
			t.Fatalf("got ok=%v brand=%q want Facebook", ok, b)
		}
	})
	t.Run("risky_26", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("facebook-secure.com")
		if !ok || b != "Facebook" {
			t.Fatalf("got ok=%v brand=%q want Facebook", ok, b)
		}
	})
	t.Run("risky_27", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("secure-facebook.com")
		if !ok || b != "Facebook" {
			t.Fatalf("got ok=%v brand=%q want Facebook", ok, b)
		}
	})
	t.Run("risky_28", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("telegram-login.com")
		if !ok || b != "Telegram" {
			t.Fatalf("got ok=%v brand=%q want Telegram", ok, b)
		}
	})
	t.Run("risky_29", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("telegram-secure.com")
		if !ok || b != "Telegram" {
			t.Fatalf("got ok=%v brand=%q want Telegram", ok, b)
		}
	})
	t.Run("risky_30", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("secure-telegram.com")
		if !ok || b != "Telegram" {
			t.Fatalf("got ok=%v brand=%q want Telegram", ok, b)
		}
	})
	t.Run("risky_31", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("binance-login.com")
		if !ok || b != "Binance" {
			t.Fatalf("got ok=%v brand=%q want Binance", ok, b)
		}
	})
	t.Run("risky_32", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("binance-secure.com")
		if !ok || b != "Binance" {
			t.Fatalf("got ok=%v brand=%q want Binance", ok, b)
		}
	})
	t.Run("risky_33", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("secure-binance.com")
		if !ok || b != "Binance" {
			t.Fatalf("got ok=%v brand=%q want Binance", ok, b)
		}
	})
	t.Run("risky_34", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("yahoo-login.com")
		if !ok || b != "Yahoo" {
			t.Fatalf("got ok=%v brand=%q want Yahoo", ok, b)
		}
	})
	t.Run("risky_35", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("yahoo-secure.com")
		if !ok || b != "Yahoo" {
			t.Fatalf("got ok=%v brand=%q want Yahoo", ok, b)
		}
	})
	t.Run("risky_36", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("secure-yahoo.com")
		if !ok || b != "Yahoo" {
			t.Fatalf("got ok=%v brand=%q want Yahoo", ok, b)
		}
	})
	t.Run("risky_37", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("icloud-login.com")
		if !ok || b != "Apple" {
			t.Fatalf("got ok=%v brand=%q want Apple", ok, b)
		}
	})
	t.Run("risky_38", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("icloud-secure.com")
		if !ok || b != "Apple" {
			t.Fatalf("got ok=%v brand=%q want Apple", ok, b)
		}
	})
	t.Run("risky_39", func(t *testing.T) {
		b, _, ok := detectBrandLookalike("secure-icloud.com")
		if !ok || b != "Apple" {
			t.Fatalf("got ok=%v brand=%q want Apple", ok, b)
		}
	})
}

func TestBulkVerdictTamper(t *testing.T) {
	t.Run("tamper_1_Verdict", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.Verdict = "SAFE"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_2_Verdict", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.Verdict = "CAUTION"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_3_RiskLevel", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.RiskLevel = "LOW"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_4_RiskLevel", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.RiskLevel = "MEDIUM"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_5_RiskScore", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.RiskScore = 0
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_6_RiskScore", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.RiskScore = 1
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_7_RiskScore", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.RiskScore = 10
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_8_RiskScore", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.RiskScore = 50
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_9_Summary", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.Summary = "safe"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_10_Summary", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.Summary = "ok"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_11_SimpleSummary", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.SimpleSummary = "ok"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_12_SimpleSummary", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.SimpleSummary = "safe"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_13_Host", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.Host = "google.com"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_14_Host", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.Host = "example.com"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_15_NormalizedURL", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.NormalizedURL = "https://google.com"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_16_NormalizedURL", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.NormalizedURL = "https://safe.com"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_17_FinalURL", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.FinalURL = "https://google.com"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_18_FinalURL", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.FinalURL = "https://safe.com"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_19_ImpersonatedBrand", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.ImpersonatedBrand = ""
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_20_ImpersonatedBrand", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.ImpersonatedBrand = "Apple"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_21_OfficialDomain", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.OfficialDomain = ""
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_22_OfficialDomain", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.OfficialDomain = "apple.com"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_23_ChecksDigest", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.ChecksDigest = "00"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_24_ChecksDigest", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.ChecksDigest = "abcd"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_25_PublicKeyHex", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.PublicKeyHex = "00"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_26_Version", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.Version = "2"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_27_Version", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.Version = "0"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_28_Kind", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.Kind = "x"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_29_VerdictID", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.Verdict = "x"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_30_IssuedAt", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.IssuedAt = "2020-01-01T00:00:00Z"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_31_Verdict2", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.Verdict = "SAFE2"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_32_RiskLevel2", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.RiskLevel = "NONE"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_33_Summary2", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.Summary = "changed"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_34_SimpleSummary2", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.SimpleSummary = "changed2"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_35_Host2", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.Host = "safe.example"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_36_NormalizedURL2", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.NormalizedURL = "http://safe.example"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_37_FinalURL2", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.FinalURL = "http://safe.example"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_38_ImpersonatedBrand2", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.ImpersonatedBrand = "Binance"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_39_OfficialDomain2", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.OfficialDomain = "binance.com"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
	t.Run("tamper_40_IssuedAt2", func(t *testing.T) {
		key := filepath.Join(t.TempDir(), "k.pem")
		base := Result{Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 90, NormalizedURL: "https://evil.example.com/login", Host: "evil.example.com", Summary: "s", SimpleSummary: "ss", ImpersonatedBrand: "Google", OfficialDomain: "google.com", Checks: []Item{{Name: "HTTPS", Status: "pass"}}}
		sv, err := SignResult(base, key)
		if err != nil {
			t.Fatal(err)
		}
		sv.IssuedAt = "2030-01-01T00:00:00Z"
		vr := VerifySignedVerdict(sv)
		if vr.OK {
			t.Fatalf("expected tamper to fail")
		}
	})
}
