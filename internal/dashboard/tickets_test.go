package dashboard

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestTicketsAPI_CreateListStatus(t *testing.T) {
	s := NewServer()
	dir := t.TempDir()
	report := filepath.Join(dir, "r.json")
	if err := os.WriteFile(report, []byte(`{"target":"https://example.com","findings":[{"id":"A","title":"Missing CSP","severity":"high","endpoint":"/"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	store := filepath.Join(dir, "tickets.json")

	// create
	body, _ := json.Marshal(map[string]any{"report_path": report, "min_severity": "high", "store": store})
	req := httptest.NewRequest(http.MethodPost, "/api/tickets/create", bytes.NewReader(body))
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("create code=%d body=%s", w.Code, w.Body.String())
	}
	var created map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if len(created["created"].([]any)) != 1 {
		t.Fatalf("created=%v", created)
	}

	// list
	req = httptest.NewRequest(http.MethodGet, "/api/tickets?store="+store, nil)
	w = httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("list code=%d body=%s", w.Code, w.Body.String())
	}
	var list map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	items := list["tickets"].([]any)
	if len(items) != 1 {
		t.Fatalf("items=%v", items)
	}
	id := items[0].(map[string]any)["id"].(string)

	// status
	body, _ = json.Marshal(map[string]any{"id": id, "status": "resolved", "store": store})
	req = httptest.NewRequest(http.MethodPost, "/api/tickets/status", bytes.NewReader(body))
	w = httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("status code=%d body=%s", w.Code, w.Body.String())
	}
}
