package dashboard

import "net/http"

func (s *Server) handleOWASPLatest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.lastMu.RLock()
	v := s.lastOWASP
	s.lastMu.RUnlock()
	if v == nil {
		http.Error(w, "no latest owasp report", http.StatusNotFound)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "report": v})
}

func (s *Server) handleAudit360Latest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.lastMu.RLock()
	v := s.lastAudit360
	s.lastMu.RUnlock()
	if v == nil {
		http.Error(w, "no latest audit360 report", http.StatusNotFound)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "report": v})
}
