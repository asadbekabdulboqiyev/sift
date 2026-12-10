package engine

import (
	"net/http"
	"net/http/cookiejar"
)

// engine_session.go - per-virtual-user session state: cookie jars and the
// clients that carry them.

// newCookieJar builds a fresh per-user cookie jar. cookiejar.New is cheap
// (no I/O, no allocations beyond one empty map), so pre-creating one per
// virtual user in Run is negligible.
func newCookieJar() http.CookieJar {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil
	}
	return jar
}

// precreateJars pre-allocates and fully populates the per-user cookie jars
// (and their bound clients) for indexes 0..n-1. It runs in Run() before any
// worker goroutine starts, so the slices become structurally frozen and the
// hot request path never grows or mutates them — no lock required during a
// run. If a previous library call already created some sessions (e.g. direct
// cookieJarFor use), those are preserved and the remaining slots filled.
func (e *Engine) precreateJars(n int) {
	if n <= 0 {
		return
	}
	if len(e.cookieJars) < n || len(e.jarClients) < n {
		jars := make([]http.CookieJar, n)
		clients := make([]*http.Client, n)
		copy(jars, e.cookieJars)
		copy(clients, e.jarClients)
		e.cookieJars = jars
		e.jarClients = clients
	}
	for i := 0; i < n; i++ {
		if e.cookieJars[i] != nil {
			continue
		}
		jar := newCookieJar()
		e.cookieJars[i] = jar
		if jar != nil {
			e.jarClients[i] = &http.Client{
				Transport:     e.transport,
				Jar:           jar,
				Timeout:       e.timeout,
				CheckRedirect: checkRedirect,
			}
		}
	}
}

// ensureUserSession lazily builds the cookie jar (+bound client) for one
// virtual user. Callers must have missed the lock-free fast path; this is the
// cold path only (direct library use before Run, or a slot dropped by
// dropCookieJar). It takes sessMu because it may grow the slices; during a
// run the fast path always hits, so workers never serialize here.
func (e *Engine) ensureUserSession(userIndex int) {
	e.sessMu.Lock()
	defer e.sessMu.Unlock()
	need := userIndex + 1
	if len(e.cookieJars) < need || len(e.jarClients) < need {
		jars := make([]http.CookieJar, need)
		clients := make([]*http.Client, need)
		copy(jars, e.cookieJars)
		copy(clients, e.jarClients)
		e.cookieJars = jars
		e.jarClients = clients
	}
	if e.cookieJars[userIndex] != nil {
		return
	}
	jar := newCookieJar()
	if jar == nil {
		return
	}
	e.cookieJars[userIndex] = jar
	e.jarClients[userIndex] = &http.Client{
		Transport:     e.transport,
		Jar:           jar,
		Timeout:       e.timeout,
		CheckRedirect: checkRedirect,
	}
}

// cookieJarFor returns the per-virtual-user cookie jar used to carry login
// sessions across scenario steps. Jars only exist when keep-alive is enabled;
// without it every request is a fresh session. The fast path is a single
// slice read with no lock — the previous implementation took the global
// sessMu for every request, serializing all workers at high concurrency.
func (e *Engine) cookieJarFor(userIndex int) http.CookieJar {
	if userIndex < 0 || !e.keepAlive {
		return nil
	}
	jars := e.cookieJars
	if userIndex < len(jars) {
		if jar := jars[userIndex]; jar != nil {
			return jar
		}
	}
	// Miss: not pre-created yet or the slot was dropped. Cold path only.
	e.ensureUserSession(userIndex)
	if userIndex < len(e.cookieJars) {
		return e.cookieJars[userIndex]
	}
	return nil
}

// dropCookieJar discards the session cookies of one virtual user. Its slot is
// set to nil and a fresh jar (and client) is lazily recreated on the user's
// next request. Per-index writes are safe because a user index is owned by
// exactly one worker goroutine during a run — callers must follow that
// invariant (never drop another worker's index concurrently).
func (e *Engine) dropCookieJar(userIndex int) {
	if userIndex < 0 || !e.keepAlive {
		return
	}
	if userIndex < len(e.cookieJars) {
		e.cookieJars[userIndex] = nil
	}
	if userIndex < len(e.jarClients) {
		e.jarClients[userIndex] = nil
	}
}
