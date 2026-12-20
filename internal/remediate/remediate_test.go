package remediate

import (
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
)

func TestAllStableAndComplete(t *testing.T) {
	all := All()
	if len(all) != 8 {
		t.Fatalf("All() len = %d, want 8", len(all))
	}
	wantOrder := []Category{
		CategoryBOLA,
		CategoryRace,
		CategoryGraphQL,
		CategoryDLP,
		CategoryJWT,
		CategoryInjection,
		CategorySOAP,
		CategoryHeaders,
	}
	for i, want := range wantOrder {
		if all[i].Category != want {
			t.Fatalf("All()[%d].Category = %q, want %q", i, all[i].Category, want)
		}
	}
	// Stability: second call same order and contents.
	all2 := All()
	for i := range all {
		if all2[i].Category != all[i].Category || all2[i].Title != all[i].Title {
			t.Fatalf("All() not stable at %d", i)
		}
	}
}

func TestForAllCategories(t *testing.T) {
	for _, c := range []Category{
		CategoryBOLA, CategoryRace, CategoryGraphQL, CategoryDLP,
		CategoryJWT, CategoryInjection, CategorySOAP, CategoryHeaders,
	} {
		p, ok := For(c)
		if !ok {
			t.Fatalf("For(%q) not found", c)
		}
		if p.Category != c {
			t.Fatalf("For(%q).Category = %q", c, p.Category)
		}
		if strings.TrimSpace(p.Title) == "" || strings.TrimSpace(p.Summary) == "" {
			t.Fatalf("For(%q) missing title/summary", c)
		}
	}
	if _, ok := For(Category("nope")); ok {
		t.Fatal("For(unknown) should be false")
	}
}

func TestPlaybookArtifactsComplete(t *testing.T) {
	wantVirtual := []Lang{LangShield, LangNginx, LangEnvoy}
	wantCode := []Lang{LangGo, LangJava, LangNode, LangPython}
	for _, p := range All() {
		p := p
		t.Run(string(p.Category), func(t *testing.T) {
			if len(p.Virtual) != 3 {
				t.Fatalf("virtual len = %d, want 3", len(p.Virtual))
			}
			if len(p.Code) != 4 {
				t.Fatalf("code len = %d, want 4", len(p.Code))
			}
			for i, want := range wantVirtual {
				a := p.Virtual[i]
				if a.Lang != want {
					t.Fatalf("virtual[%d].Lang = %q, want %q", i, a.Lang, want)
				}
				if strings.TrimSpace(a.Title) == "" || strings.TrimSpace(a.Code) == "" {
					t.Fatalf("virtual[%d] empty title/code", i)
				}
			}
			for i, want := range wantCode {
				a := p.Code[i]
				if a.Lang != want {
					t.Fatalf("code[%d].Lang = %q, want %q", i, a.Lang, want)
				}
				if strings.TrimSpace(a.Title) == "" || strings.TrimSpace(a.Code) == "" {
					t.Fatalf("code[%d] empty title/code", i)
				}
			}
		})
	}
}

func TestNoRealSecretsInSnippets(t *testing.T) {
	// Patterns that look like real secrets/tokens/keys. Placeholders/env refs are allowed.
	bad := []*regexp.Regexp{
		regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
		regexp.MustCompile(`(?i)sk[-_](live|test)?[-_][A-Za-z0-9]{16,}`),
		regexp.MustCompile(`-----BEGIN (RSA |EC |OPENSSH |)PRIVATE KEY-----`),
		regexp.MustCompile(`(?i)password\s*[:=]\s*["'][^"']{6,}["']`),
		regexp.MustCompile(`(?i)api[_-]?key\s*[:=]\s*["'][A-Za-z0-9_\-]{16,}["']`),
		regexp.MustCompile(`ghp_[A-Za-z0-9]{20,}`),
		regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`),
	}
	for _, p := range All() {
		for _, a := range append(append([]Artifact{}, p.Virtual...), p.Code...) {
			for _, re := range bad {
				if re.MatchString(a.Code) {
					t.Fatalf("snippet %s/%s contains secret-like pattern %s", p.Category, a.Lang, re)
				}
			}
		}
	}
}

func TestClassify(t *testing.T) {
	tests := []struct {
		name string
		in   []string
		want []Category
	}{
		{name: "bola", in: []string{"BOLA/IDOR: user A can read /api/v1/accounts/42"}, want: []Category{CategoryBOLA}},
		{name: "race", in: []string{"Financial race condition: double-spend on /transfer"}, want: []Category{CategoryRace}},
		{name: "graphql", in: []string{"GraphQL batching alias overload allows 20 operations"}, want: []Category{CategoryGraphQL}},
		{name: "dlp", in: []string{"Response leaks unmasked PAN/PINFL cardholder data"}, want: []Category{CategoryDLP}},
		{name: "jwt", in: []string{"FAPI/JWT: alg:none token accepted (PKCE missing)"}, want: []Category{CategoryJWT}},
		{name: "sqli", in: []string{"SQL injection (SQLi) in id parameter"}, want: []Category{CategoryInjection}},
		{name: "ssti", in: []string{"SSTI template injection confirmed"}, want: []Category{CategoryInjection}},
		{name: "xxe", in: []string{"XXE XML external entity in upload"}, want: []Category{CategoryInjection}},
		{name: "soap", in: []string{"SOAP/WSDL XXE via DOCTYPE"}, want: []Category{CategoryInjection, CategorySOAP}},
		{name: "headers", in: []string{"Missing security headers: HSTS and CSP"}, want: []Category{CategoryHeaders}},
		{name: "mixed case", in: []string{"bOlA", "GraphQL Introspection"}, want: []Category{CategoryBOLA, CategoryGraphQL}},
		{name: "dedup and stable", in: []string{"race", "double spend", "RACE condition"}, want: []Category{CategoryRace}},
		{name: "unknown", in: []string{"totally benign informational note"}, want: nil},
		{name: "empty", in: []string{"", "  "}, want: nil},
		{name: "none", in: nil, want: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Classify(tt.in...)
			if !equalCats(got, tt.want) {
				t.Fatalf("Classify(%v) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

func TestClassifyRepresentativeRealWorld(t *testing.T) {
	// Representative strings mirroring actual Sift finding vocabulary.
	cases := map[string]Category{
		"BOLA-BOLA: user B can access object":                CategoryBOLA,
		"Financial race condition: double_spend":             CategoryRace,
		"GraphQL introspection is enabled":                   CategoryGraphQL,
		"Unmasked PAN (VISA) detected in response body":      CategoryDLP,
		"FAPI-JWT_NONE: server accepts unsigned token":       CategoryJWT,
		"SQLi error-based injection in parameter q":          CategoryInjection,
		"SOAP: XXE / DTD expansion":                          CategorySOAP,
		"Missing security header: Strict-Transport-Security": CategoryHeaders,
	}
	for text, want := range cases {
		got := Classify(text)
		if len(got) == 0 || got[0] != want {
			// allow extra categories but must include want
			found := false
			for _, g := range got {
				if g == want {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("Classify(%q) = %v, want to include %v", text, got, want)
			}
		}
	}
}

func TestArtifactsFiltering(t *testing.T) {
	p, ok := For(CategoryBOLA)
	if !ok {
		t.Fatal("missing BOLA")
	}
	all := p.Artifacts("")
	if len(all) != 7 {
		t.Fatalf("Artifacts(\"\") len = %d, want 7", len(all))
	}
	// order: virtual then code
	wantOrder := []Lang{LangShield, LangNginx, LangEnvoy, LangGo, LangJava, LangNode, LangPython}
	for i, w := range wantOrder {
		if all[i].Lang != w {
			t.Fatalf("Artifacts(\"\")[%d]=%s want %s", i, all[i].Lang, w)
		}
	}
	onlyGo := p.Artifacts(LangGo)
	if len(onlyGo) != 1 || onlyGo[0].Lang != LangGo {
		t.Fatalf("Artifacts(go) = %+v", onlyGo)
	}
	onlyShield := p.Artifacts(LangShield)
	if len(onlyShield) != 1 || onlyShield[0].Lang != LangShield {
		t.Fatalf("Artifacts(shield) = %+v", onlyShield)
	}
	if got := p.Artifacts(Lang("rust")); got != nil {
		t.Fatalf("unknown lang should return nil, got %v", got)
	}
}

func TestSummary(t *testing.T) {
	s := Summary("BOLA/IDOR on account endpoint")
	if s == "" {
		t.Fatal("expected non-empty summary")
	}
	if !strings.Contains(s, "BOLA") && !strings.Contains(strings.ToLower(s), "object") {
		t.Fatalf("summary missing BOLA context: %q", s)
	}
	// non-truncated: should mention virtual and code measures (from our summary text)
	if len(s) < 40 {
		t.Fatalf("summary too short: %q", s)
	}
	if got := Summary("nothing relevant here"); got != "" {
		t.Fatalf("unknown summary = %q, want empty", got)
	}
	multi := Summary("GraphQL batching with JWT alg:none")
	if !strings.Contains(multi, "GraphQL") || !strings.Contains(multi, "JWT") {
		t.Fatalf("multi summary missing parts: %q", multi)
	}
}

func TestAllCategoriesHaveConcreteCode(t *testing.T) {
	markers := map[Category][]string{
		CategoryBOLA:      {"owner", "404"},
		CategoryRace:      {"Idempotency-Key", "UPDATE"},
		CategoryGraphQL:   {"__schema", "depth"},
		CategoryDLP:       {"luhn", "mask"},
		CategoryJWT:       {"alg", "issuer"},
		CategoryInjection: {"parameter", "DOCTYPE"},
		CategorySOAP:      {"<!doctype", "Envelope"},
		CategoryHeaders:   {"Strict-Transport-Security", "Content-Security-Policy"},
	}
	for _, p := range All() {
		blob := strings.ToLower(p.Summary)
		for _, a := range p.Artifacts("") {
			blob += "\n" + strings.ToLower(a.Code)
		}
		for _, m := range markers[p.Category] {
			if !strings.Contains(blob, strings.ToLower(m)) {
				t.Fatalf("category %s missing marker %q", p.Category, m)
			}
		}
	}
}

func TestConcurrentUse(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				all := All()
				if len(all) != 8 {
					t.Errorf("len=%d", len(all))
					return
				}
				_ = all[j%len(all)].Artifacts("")
			}
		}()
		go func() {
			defer wg.Done()
			inputs := []string{
				"BOLA/IDOR", "double-spend race", "GraphQL batching",
				"PAN leak", "JWT alg:none", "SQLi", "SOAP XXE", "missing HSTS header",
				"unknown",
			}
			for j := 0; j < 200; j++ {
				_ = Classify(inputs[j%len(inputs)])
				_ = Summary(inputs[j%len(inputs)])
			}
		}()
	}
	wg.Wait()
}

func TestCategoryOrderIsStable(t *testing.T) {
	got := make([]string, 0, 8)
	for _, p := range All() {
		got = append(got, string(p.Category))
	}
	want := append([]string{}, got...)
	sort.Strings(want)
	// They should NOT be alphabetically sorted unless by accident; we assert our explicit order.
	explicit := []string{"bola-idor", "double-spend-race", "graphql-batching", "pci-dlp", "jwt-fapi", "injection", "soap", "missing-headers"}
	for i := range explicit {
		if got[i] != explicit[i] {
			t.Fatalf("order mismatch at %d: got %v want %v", i, got, explicit)
		}
	}
	_ = want
}

func equalCats(a, b []Category) bool {
	if len(a) != len(b) {
		if len(a) == 0 && len(b) == 0 {
			return true
		}
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
