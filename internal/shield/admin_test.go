package shield

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func newAdminGateway(t *testing.T, token string, sink func(KernelBlock)) *Gateway {
	t.Helper()
	upstream, err := url.Parse("http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	g, err := New(Config{Upstream: upstream, AdminToken: token, KernelSink: sink, BanCapacity: 8, BanTTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.Close() })
	return g
}

func adminCall(g *Gateway, method, path, token, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	return rec
}

func TestAdminBanEndpoint(t *testing.T) {
	var blocks []KernelBlock
	g := newAdminGateway(t, "secret", func(b KernelBlock) { blocks = append(blocks, b) })

	rec := adminCall(g, http.MethodPost, adminBanPath, "secret", `{"client":"203.0.113.9","rule":"autopilot","reason":"confirmed SQLi"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d (%s)", rec.Code, rec.Body)
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["banned"] != true || out["new"] != true || out["client"] != "203.0.113.9" {
		t.Fatalf("response = %v", out)
	}
	if len(blocks) != 1 || blocks[0].IP.String() != "203.0.113.9" {
		t.Fatalf("kernel sink got %+v", blocks)
	}
	if !strings.Contains(blocks[0].Rule, "autopilot") || !strings.Contains(blocks[0].Rule, "SQLi") {
		t.Fatalf("rule = %q", blocks[0].Rule)
	}

	// A repeated ban extends the window but is not a new dispatch.
	rec = adminCall(g, http.MethodPost, adminBanPath, "secret", `{"client":"203.0.113.9"}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"new":false`) {
		t.Fatalf("second call = %d %s", rec.Code, rec.Body)
	}
	if len(blocks) != 1 {
		t.Fatalf("a repeated ban dispatched again: %+v", blocks)
	}
}

func TestAdminBanEndpointRejections(t *testing.T) {
	g := newAdminGateway(t, "secret", nil)
	cases := []struct {
		name   string
		method string
		token  string
		body   string
		want   int
	}{
		{"wrong token", http.MethodPost, "nope", `{"client":"1.2.3.4"}`, http.StatusUnauthorized},
		{"no token", http.MethodPost, "", `{"client":"1.2.3.4"}`, http.StatusUnauthorized},
		{"get", http.MethodGet, "secret", "", http.StatusMethodNotAllowed},
		{"bad json", http.MethodPost, "secret", `{`, http.StatusBadRequest},
		{"no client", http.MethodPost, "secret", `{}`, http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if rec := adminCall(g, tc.method, adminBanPath, tc.token, tc.body); rec.Code != tc.want {
				t.Fatalf("status = %d, want %d (%s)", rec.Code, tc.want, rec.Body)
			}
		})
	}
	// A wrong admin path is a 404, not a proxy attempt.
	if rec := adminCall(g, http.MethodPost, "/api/shield/status", "secret", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown admin path = %d", rec.Code)
	}

	// Without a configured token the route does not exist at all.
	open := newAdminGateway(t, "", nil)
	if rec := adminCall(open, http.MethodPost, adminBanPath, "", `{"client":"1.2.3.4"}`); rec.Code != http.StatusNotFound {
		t.Fatalf("disabled endpoint = %d, want 404", rec.Code)
	}
}

func TestAdminReceiptsEndpoint(t *testing.T) {
	g := newAdminGateway(t, "secret", nil)
	g.sealReceipt(http.MethodPost, "/login", "203.0.113.1", "sqli", []byte("a"))
	g.sealReceipt(http.MethodGet, "/transfer", "203.0.113.2", "ssti", []byte("b"))

	rec := adminCall(g, http.MethodGet, adminReceiptsPath, "secret", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d (%s)", rec.Code, rec.Body)
	}
	var out struct {
		Receipts []ForensicReceipt `json:"receipts"`
		Count    int               `json:"count"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Count != 2 || len(out.Receipts) != 2 {
		t.Fatalf("receipts = %+v", out)
	}
	if out.Receipts[0].Path != "/transfer" || out.Receipts[1].Path != "/login" {
		t.Fatalf("receipts are not newest-first: %+v", out.Receipts)
	}
	if out.Receipts[0].Client != "203.0.113.2" || out.Receipts[0].Hash == "" {
		t.Fatalf("receipt lost its client/hash: %+v", out.Receipts[0])
	}

	// limit takes the newest N.
	rec = adminCall(g, http.MethodGet, adminReceiptsPath+"?limit=1", "secret", "")
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Count != 1 || out.Receipts[0].Path != "/transfer" {
		t.Fatalf("limit=1 -> %+v", out)
	}

	// Same authentication as the ban endpoint.
	if rec := adminCall(g, http.MethodGet, adminReceiptsPath, "nope", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token = %d", rec.Code)
	}
	if rec := adminCall(g, http.MethodGet, adminReceiptsPath, "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no token = %d", rec.Code)
	}
	if rec := adminCall(g, http.MethodPost, adminReceiptsPath, "secret", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("post = %d", rec.Code)
	}
	// Without a configured token the route does not exist.
	open := newAdminGateway(t, "", nil)
	if rec := adminCall(open, http.MethodGet, adminReceiptsPath, "", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("disabled endpoint = %d, want 404", rec.Code)
	}
}
