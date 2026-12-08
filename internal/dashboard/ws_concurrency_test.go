package dashboard

import (
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// TestBroadcastConcurrentWritesAreSerialized pins the fix for the concurrent
// WebSocket writer crash: snapshot and run-state broadcasts originate from
// different goroutines and used to call WriteMessage directly, which
// gorilla/websocket turns into a panic ("concurrent write to websocket
// connection") and takes the whole process down. Every write now goes through
// writeWS, so this must finish without a panic (and without a data race under
// -race).
func TestBroadcastConcurrentWritesAreSerialized(t *testing.T) {
	s := NewServer()
	srv := httptest.NewServer(s)
	defer srv.Close()

	url := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws"
	conns := make([]*websocket.Conn, 0, 3)
	for i := 0; i < 3; i++ {
		c, _, err := websocket.DefaultDialer.Dial(url, nil)
		if err != nil {
			t.Fatalf("dial websocket: %v", err)
		}
		defer c.Close()
		conns = append(conns, c)
	}

	var drain sync.WaitGroup
	for _, c := range conns {
		drain.Add(1)
		go func(c *websocket.Conn) {
			defer drain.Done()
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			for {
				if _, _, err := c.ReadMessage(); err != nil {
					return
				}
			}
		}(c)
	}

	var panics atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			defer func() {
				if r := recover(); r != nil {
					panics.Add(1)
				}
			}()
			for j := 0; j < 200; j++ {
				if i%2 == 0 {
					s.UpdateSnapshot(&LiveSnapshot{Timestamp: time.Now(), RPS: float64(j)})
				} else {
					s.SetRunState(&RunState{Status: "running", Progress: float64(j)})
				}
			}
		}(i)
	}
	wg.Wait()
	drain.Wait()

	if n := panics.Load(); n > 0 {
		t.Fatalf("%d goroutine(s) panicked writing to the same websocket connection", n)
	}
}

// TestWSWriteLockRemovedOnlyAfterRefsDrain pins the refcount contract: a
// holder marked removed while writers still reference it must stay in the
// map (deleting it would hand the next writer a second mutex for the same
// connection and restore the concurrent-write panic), and must disappear
// exactly when the last reference drains.
func TestWSWriteLockRemovedOnlyAfterRefsDrain(t *testing.T) {
	s := NewServer()
	var c *websocket.Conn // nil key exercises the map/refcount logic directly

	h1 := s.acquireWSWriteLock(c)
	h2 := s.acquireWSWriteLock(c)
	if h1 != h2 {
		t.Fatal("concurrent acquires returned different holders for one connection")
	}
	present := func() bool {
		s.mu.RLock()
		defer s.mu.RUnlock()
		_, ok := s.wsWrites[c]
		return ok
	}

	s.removeWSWriteLock(c)
	if !present() {
		t.Fatal("holder deleted while writers still hold references")
	}
	s.releaseWSWriteLock(c, h1)
	if !present() {
		t.Fatal("holder deleted with one reference still outstanding")
	}
	s.releaseWSWriteLock(c, h2)
	if present() {
		t.Fatal("holder still present after drain of a removed holder")
	}

	h3 := s.acquireWSWriteLock(c)
	if h3 == h1 {
		t.Fatal("acquire after drain returned the removed holder")
	}
	s.releaseWSWriteLock(c, h3)
}
