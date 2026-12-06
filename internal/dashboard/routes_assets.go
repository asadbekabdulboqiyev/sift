package dashboard

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strings"
	"sync"
)

// assetRoutes registers the two bundled static assets. The HTML shell and the
// unknown-API fallback live in serveTail because they are the last match.
func assetRoutes() []appRoute {
	return []appRoute{
		{path: "/style.css", handler: (*Server).serveStyleCSS},
		{path: "/app.js", handler: (*Server).serveAppJS},
		{path: "/verify", handler: (*Server).serveVerifyPage},
	}
}

// serveTail handles the fall-through cases: the JSON 404 for unknown API paths,
// the HTML shell, and the plain 404 for everything else. It runs only after no
// route in appRoutes matched, so an unknown /api/... path cannot fall through
// to the HTML shell and be mistaken for success by a caller.
func (s *Server) serveTail(w http.ResponseWriter, r *http.Request, path string) {
	if path == "/api" || strings.HasPrefix(path, "/api/") {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"ok":false,"error":"unknown API endpoint"}`))
		return
	}
	if path == "/" || path == "/index.html" {
		s.serveIndex(w, r)
		return
	}
	http.NotFound(w, r)
}

func (s *Server) serveStyleCSS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	w.Header().Set("Pragma", "no-cache")
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(loadDashboardAsset("style.css", dashboardCSS))
}

func (s *Server) serveAppJS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	w.Header().Set("Pragma", "no-cache")
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(loadDashboardJS())
}

func (s *Server) serveIndex(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	w.Header().Set("Pragma", "no-cache")
	if r.Method == http.MethodHead {
		return
	}
	s.serveIndexHTML(w)
}

// verifyScriptHashes returns the CSP source list for the /verify page's inline
// script. The page is a fixed document, so hashing it once gives a policy that
// allows exactly that script and nothing else - no 'unsafe-inline', so an
// injected script (through a query string or an uploaded file name) cannot run.
var verifyScriptHashes = sync.OnceValue(func() string {
	var parts []string
	rest := verifyPageHTML
	for {
		i := strings.Index(rest, "<script")
		if i < 0 {
			break
		}
		open := strings.Index(rest[i:], ">")
		if open < 0 {
			break
		}
		start := i + open + 1
		j := strings.Index(rest[start:], "</script>")
		if j < 0 {
			break
		}
		sum := sha256.Sum256([]byte(rest[start : start+j]))
		parts = append(parts, "'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'")
		rest = rest[start+j:]
	}
	if len(parts) == 0 {
		return "'none'"
	}
	return strings.Join(parts, " ")
})

func (s *Server) serveVerifyPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Standalone page uses a small inline script for the tamper-test demo.
	// It is admitted by its SHA-256 hash, not by 'unsafe-inline', so no other
	// inline script can run. Inline style attributes still need the style
	// exception; they cannot execute code.
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src "+verifyScriptHashes()+"; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	w.Header().Set("Pragma", "no-cache")
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write([]byte(verifyPageHTML))
}
