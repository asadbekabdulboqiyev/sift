package audit360

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestBaselineNoisyForURLDetectsVolatileResponses(t *testing.T) {
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := n.Add(1)
		// Structurally different, high-entropy body each time.
		if v%2 == 1 {
			fmt.Fprintf(w, `{"session":"a1b2c3-%d","user":"alice","items":[%d,%d,%d],"ts":%d}`, v, v, v+1, v+2, 1710000000+v)
		} else {
			fmt.Fprintf(w, `<html><body><div id="x9z-%d">Random %d content QwErTy!@#</div><p>%d</p></body></html>`, v, v*9973, v)
		}
	}))
	defer srv.Close()

	noisy, reason := baselineNoisyForURL(context.Background(), srv.URL, nil)
	if !noisy {
		t.Fatalf("expected noisy baseline, got stable (reason=%q)", reason)
	}
}

func TestBaselineNoisyForURLStable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","service":"demo"}`))
	}))
	defer srv.Close()

	noisy, reason := baselineNoisyForURL(context.Background(), srv.URL, nil)
	if noisy {
		t.Fatalf("stable endpoint flagged noisy: %s", reason)
	}
}
