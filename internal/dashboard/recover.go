package dashboard

// recover.go - panic containment for the dashboard process.
//
// The dashboard is a long-lived process shared by the run engine, scanners
// and the HTTP handlers. A panic in one request must not take the whole
// process down: the middleware turns it into a 500, and logs a sanitized
// trace (method and path, never headers, query values or body) to the audit
// trail.

import (
	"fmt"
	"log"
	"net/http"
	"runtime/debug"

	"github.com/asadbekabdulboqiyev/sift/internal/shared"
)

// recoverMiddleware contains a panicking handler.
func recoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			rec := recover()
			if rec == nil {
				return
			}
			// Sanitized: the URL path only (no query, which can carry tokens),
			// no headers, no body. The stack is code locations, not data.
			log.Printf("dashboard: panic serving %s %s: %s\n%s", shared.LogSafe(r.Method), shared.LogSafe(r.URL.Path), shared.LogSafe(fmt.Sprint(rec)), debug.Stack())
			http.Error(w, "internal error", http.StatusInternalServerError)
		}()
		next.ServeHTTP(w, r)
	})
}
