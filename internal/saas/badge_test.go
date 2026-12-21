package saas

import (
	"context"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// assertWellFormedXML walks every token: a broken badge would break a
// customer's page, so the renderer is checked as XML, not as a substring.
func assertWellFormedXML(t *testing.T, svg string) {
	t.Helper()
	dec := xml.NewDecoder(strings.NewReader(svg))
	for {
		_, err := dec.Token()
		if err == io.EOF {
			return
		}
		if err != nil {
			t.Fatalf("badge is not well-formed XML: %v\n%s", err, svg)
		}
	}
}

func TestFormatRPS(t *testing.T) {
	cases := map[int64]string{
		0: "0", 999: "999", 1000: "1k", 1500: "1.5k", 25_000: "25k",
		150_000: "150k", 1_000_000: "1M", 1_500_000: "1.5M",
	}
	for in, want := range cases {
		if got := FormatRPS(in); got != want {
			t.Errorf("FormatRPS(%d) = %q, want %q", in, got, want)
		}
	}
}

func TestRenderBadgeVerified(t *testing.T) {
	b := Badge{Domain: "bank.uz", TenantID: "t1", Score: 98, MaxRPS: 150_000, Grade: "A"}
	svg := RenderBadge(b, true)
	assertWellFormedXML(t, svg)
	for _, want := range []string{"Sift Verified", "98/100", "150k RPS", scoreColor(98), `role="img"`, `aria-label="Sift Verified | 98/100 | 150k RPS"`} {
		if !strings.Contains(svg, want) {
			t.Errorf("verified badge is missing %q:\n%s", want, svg)
		}
	}
	// No scripts, no external references: it is safe to embed anywhere.
	for _, banned := range []string{"<script", "javascript:", "<image", "href="} {
		if strings.Contains(svg, banned) {
			t.Errorf("badge contains %q:\n%s", banned, svg)
		}
	}
}

func TestRenderBadgeUnverified(t *testing.T) {
	// Even with a perfect score on record, verified=false renders grey.
	svg := RenderBadge(Badge{Score: 100, MaxRPS: 1_000_000}, false)
	assertWellFormedXML(t, svg)
	if !strings.Contains(svg, "Unverified") || !strings.Contains(svg, "#6e7781") {
		t.Fatalf("unverified badge:\n%s", svg)
	}
	if strings.Contains(svg, "100/100") || strings.Contains(svg, "RPS") {
		t.Fatalf("an unverified badge leaked the score:\n%s", svg)
	}
}

func TestScoreColor(t *testing.T) {
	if scoreColor(95) != "#2ea44f" || scoreColor(75) != "#d29922" || scoreColor(40) != "#cf222e" {
		t.Fatal("score bands are wrong")
	}
}

func TestBadgeDomain(t *testing.T) {
	cases := map[string]string{
		"/api/badge/bank.uz.svg": "bank.uz",
		"/api/badge/BANK.UZ.svg": "bank.uz",
	}
	for path, want := range cases {
		got, err := badgeDomain(path)
		if err != nil || got != want {
			t.Errorf("badgeDomain(%q) = %q, %v; want %q", path, got, err, want)
		}
	}
	for _, bad := range []string{"/api/badge/.svg", "/api/badge/bank.uz", "/api/badge/a/b.svg", "/other/bank.uz.svg", "/api/badge/localhost.svg"} {
		if _, err := badgeDomain(bad); err == nil {
			t.Errorf("badgeDomain(%q) accepted", bad)
		}
	}
}

func TestBadgeRepoMemStore(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	repo := s.Badges()
	expires := testNow.Add(24 * time.Hour)
	b := Badge{Domain: "bank.uz", TenantID: "t-free", Score: 88, MaxRPS: 25_000, Grade: "B", ExpiresAt: expires}
	if err := repo.Upsert(ctx, b); err != nil {
		t.Fatal(err)
	}
	got, err := repo.Get(ctx, "bank.uz")
	if err != nil || got.Score != 88 || got.UpdatedAt.IsZero() {
		t.Fatalf("Get = %+v, %v", got, err)
	}
	if _, err := repo.Get(ctx, "missing.uz"); err != ErrNotFound {
		t.Fatalf("missing Get = %v", err)
	}
	if err := repo.Upsert(ctx, Badge{Domain: "x.uz", TenantID: "t-free", Score: 101}); err == nil {
		t.Fatal("score 101 accepted")
	}
	if err := repo.Upsert(ctx, Badge{Domain: "x.uz", TenantID: "", Score: 10}); err == nil {
		t.Fatal("empty tenant accepted")
	}
	if err := repo.Upsert(ctx, Badge{Domain: "", TenantID: "t-free", Score: 10}); err == nil {
		t.Fatal("empty domain accepted")
	}
}

// badgeServer mounts the handler over a store with one good and one expired badge.
func badgeServer(t *testing.T) (*httptest.Server, *MemStore) {
	t.Helper()
	s := newTestStore(t)
	ctx := context.Background()
	if err := s.Badges().Upsert(ctx, Badge{Domain: "bank.uz", TenantID: "t-free", Score: 98, MaxRPS: 150_000, Grade: "A", ExpiresAt: testNow.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := s.Badges().Upsert(ctx, Badge{Domain: "old.uz", TenantID: "t-free", Score: 99, MaxRPS: 1, ExpiresAt: testNow.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(BadgePath, BadgeHandler(s.Badges(), func() time.Time { return testNow }))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, s
}

func TestBadgeHandler(t *testing.T) {
	srv, _ := badgeServer(t)

	get := func(path string, headers map[string]string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = resp.Body.Close() })
		return resp
	}

	resp := get("/api/badge/bank.uz.svg", nil)
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "image/svg+xml") {
		t.Fatalf("content type = %q", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "max-age=") {
		t.Fatalf("cache control = %q", cc)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing nosniff")
	}
	if !strings.Contains(string(body), "98/100") || !strings.Contains(string(body), "150k RPS") {
		t.Fatalf("badge body:\n%s", body)
	}
	etag := resp.Header.Get("ETag")
	if etag == "" {
		t.Fatal("no ETag")
	}

	// Conditional request: the second fetch is a 304.
	if resp := get("/api/badge/bank.uz.svg", map[string]string{"If-None-Match": etag}); resp.StatusCode != http.StatusNotModified {
		t.Fatalf("conditional status = %d, want 304", resp.StatusCode)
	}

	// Expired and unknown domains both render Unverified.
	for _, path := range []string{"/api/badge/old.uz.svg", "/api/badge/missing.uz.svg"} {
		resp := get(path, nil)
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 || !strings.Contains(string(body), "Unverified") {
			t.Errorf("%s: status %d body %s", path, resp.StatusCode, body)
		}
	}

	// Method and path validation.
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/badge/bank.uz.svg", nil)
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST status = %v", resp.StatusCode)
	}
	if resp := get("/api/badge/nodomain.svg", nil); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("invalid domain status = %d", resp.StatusCode)
	}

	// HEAD returns the headers and no body.
	req, _ = http.NewRequest(http.MethodHead, srv.URL+"/api/badge/bank.uz.svg", nil)
	headResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = headResp.Body.Close() }()
	headBody, _ := io.ReadAll(headResp.Body)
	if headResp.StatusCode != 200 || len(headBody) != 0 {
		t.Errorf("HEAD: status %d, %d body bytes", headResp.StatusCode, len(headBody))
	}
}
