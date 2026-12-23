package dashboard

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// TestServeIndexHTMLMirrorsRBAC pins the shell contract the frontend relies on
// to fail closed: when RBAC is enforced the served page carries
// data-rbac-enabled="true", and when it is not the attribute is absent (the UI
// must not invent a restriction the server does not enforce).
func TestServeIndexHTMLMirrorsRBAC(t *testing.T) {
	serve := func(s *Server) string {
		t.Helper()
		rec := httptest.NewRecorder()
		s.serveIndexHTML(rec)
		if rec.Code != 200 {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		return rec.Body.String()
	}

	off := serve(&Server{version: "test"})
	if strings.Contains(off, "data-rbac-enabled") {
		t.Error("page must not claim RBAC when the server does not enforce it")
	}
	if !strings.Contains(off, `src="/app.js?v=test"`) || !strings.Contains(off, `href="/style.css?v=test"`) {
		t.Error("cache-busted asset URLs missing")
	}

	s := &Server{version: "test"}
	s.rbacEnabled = true
	on := serve(s)
	if !strings.Contains(on, `data-rbac-enabled="true"`) {
		t.Error(`page must carry data-rbac-enabled="true" when RBAC is enforced`)
	}
	if strings.Count(on, "<body") != strings.Count(off, "<body") {
		t.Error("attribute injection must not add or remove body tags")
	}
}
