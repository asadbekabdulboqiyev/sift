package dashboard

// remediate_test.go - the remediation API behind the topology inspector.
//
// GET /api/remediate classifies finding text and returns the matching
// playbooks; it is read-only and serves static reference data.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/remediate"
)

func remediateGET(t *testing.T, s *Server, query string) (int, map[string]any) {
	t.Helper()
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/remediate"+query, nil))
	var out map[string]any
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode: %v", err)
		}
	}
	return rec.Code, out
}

func TestRemediateEndpoint(t *testing.T) {
	s := NewServer()

	code, out := remediateGET(t, s, "?q=GraphQL+batching+alias+overloading")
	if code != http.StatusOK {
		t.Fatalf("status = %d: %v", code, out)
	}
	playbooks := out["playbooks"].([]any)
	if len(playbooks) == 0 {
		t.Fatal("no playbook for a GraphQL batching finding")
	}
	first := playbooks[0].(map[string]any)
	if first["category"] != string(remediate.CategoryGraphQL) {
		t.Fatalf("category = %v", first["category"])
	}
	if len(first["virtual"].([]any)) != 3 || len(first["code"].([]any)) != 4 {
		t.Fatalf("playbook is not complete: %v", first)
	}

	// A language filter returns only that language.
	code, out = remediateGET(t, s, "?q=BOLA+another+user's+account+readable&lang=java")
	if code != http.StatusOK {
		t.Fatalf("status = %d", code)
	}
	for _, raw := range out["playbooks"].([]any) {
		pb := raw.(map[string]any)
		for _, group := range []string{"virtual", "code"} {
			if arts, ok := pb[group].([]any); ok {
				for _, a := range arts {
					if a.(map[string]any)["lang"] != "java" {
						t.Fatalf("lang filter leaked %v", a)
					}
				}
			}
		}
	}

	// Unknown text is an honest empty answer, not an invented playbook.
	code, out = remediateGET(t, s, "?q=something+entirely+unrelated")
	if code != http.StatusOK || len(out["playbooks"].([]any)) != 0 {
		t.Fatalf("unknown text: code=%d out=%v", code, out)
	}

	if code, _ := remediateGET(t, s, ""); code != http.StatusBadRequest {
		t.Fatalf("missing q: status = %d, want 400", code)
	}

	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/remediate", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST: status = %d, want 405", rec.Code)
	}
}
