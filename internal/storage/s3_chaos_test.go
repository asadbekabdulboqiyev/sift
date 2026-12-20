package storage

// s3_chaos_test.go - an S3 endpoint that disconnects mid-upload.
//
// The storage layer must never leave a partial object visible: a failed Put
// returns an error and the key stays absent, and a retry after recovery uploads
// the exact bytes.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// TestS3BlobStoreChaosDisconnectAndRecover fails the first uploads, proves no
// partial object is readable, then recovers and proves the retry is exact.
func TestS3BlobStoreChaosDisconnectAndRecover(t *testing.T) {
	ctx := context.Background()
	var failPuts atomic.Int32
	failPuts.Store(2)
	var mu sync.Mutex
	objects := map[string][]byte{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(r.URL.Path, "/bucket/")
		switch r.Method {
		case http.MethodPut:
			raw, _ := io.ReadAll(r.Body)
			if failPuts.Add(-1) >= 0 {
				// The endpoint accepted bytes then went away: nothing stored.
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			mu.Lock()
			objects[key] = append([]byte(nil), raw...)
			mu.Unlock()
			w.Header().Set("ETag", `"etag"`)
		case http.MethodGet:
			mu.Lock()
			v, ok := objects[key]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(v)
		case http.MethodHead:
			mu.Lock()
			v, ok := objects[key]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", itoa(len(v)))
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()
	store := newTestS3(t, srv.URL)

	payload := []byte("sovereign-evidence-bundle")
	if _, err := store.Put(ctx, "k1", bytes.NewReader(payload), "text/plain"); err == nil {
		t.Fatal("first Put against a failing endpoint returned no error")
	}
	if _, _, err := store.Get(ctx, "k1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a partial object is visible after a failed Put: %v", err)
	}
	if _, err := store.Put(ctx, "k1", bytes.NewReader(payload), "text/plain"); err == nil {
		t.Fatal("second Put against a failing endpoint returned no error")
	}
	if _, _, err := store.Get(ctx, "k1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a partial object is visible after the second failure: %v", err)
	}

	// Endpoint recovers: the retry stores the exact bytes.
	if _, err := store.Put(ctx, "k1", bytes.NewReader(payload), "text/plain"); err != nil {
		t.Fatalf("Put after recovery: %v", err)
	}
	rc, info, err := store.Get(ctx, "k1")
	if err != nil {
		t.Fatalf("Get after recovery: %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("round trip corrupted: %q", got)
	}
	if info.Size != int64(len(payload)) {
		t.Fatalf("size = %d, want %d", info.Size, len(payload))
	}

	// The healthy endpoint survives a concurrent burst without corruption.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			body := []byte(strings.Repeat("x", 100) + itoa(i))
			if _, err := store.Put(ctx, "burst-"+itoa(i), bytes.NewReader(body), "text/plain"); err != nil {
				t.Errorf("burst Put %d: %v", i, err)
			}
		}(i)
	}
	wg.Wait()
	mu.Lock()
	n := len(objects)
	mu.Unlock()
	if n < 17 {
		t.Fatalf("stored objects = %d, want 17", n)
	}
}
