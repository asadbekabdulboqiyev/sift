package storage

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/awsv4"
)

// fakeS3 is a minimal in-memory S3 endpoint: path-style object PUT/GET/HEAD/
// DELETE under /bucket/.
type fakeS3 struct {
	mu      sync.Mutex
	objects map[string][]byte
	lastReq *http.Request
	lastSHA string
}

func newFakeS3(t *testing.T) (*fakeS3, *httptest.Server) {
	t.Helper()
	f := &fakeS3{objects: map[string][]byte{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.lastReq = r.Clone(context.Background())
		f.lastSHA = r.Header.Get("X-Amz-Content-Sha256")
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		key, ok := strings.CutPrefix(r.URL.Path, "/bucket/")
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.Method {
		case http.MethodPut:
			raw, _ := io.ReadAll(r.Body)
			if got := awsv4.SHA256Hex(raw); got != f.lastSHA {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte("sha mismatch"))
				return
			}
			f.objects[key] = raw
			w.Header().Set("ETag", `"etag"`)
		case http.MethodGet:
			v, ok := f.objects[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(v)
		case http.MethodHead:
			v, ok := f.objects[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", itoa(len(v)))
		case http.MethodDelete:
			if _, ok := f.objects[key]; !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			delete(f.objects, key)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(srv.Close)
	return f, srv
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func newTestS3(t *testing.T, srvURL string) *S3BlobStore {
	t.Helper()
	s, err := NewS3BlobStore(S3Config{
		Endpoint: srvURL, Region: "us-east-1", Bucket: "bucket",
		AccessKey: "AKIDEXAMPLE", SecretKey: "secret", PathStyle: true,
	})
	if err != nil {
		t.Fatalf("NewS3BlobStore: %v", err)
	}
	return s
}

func TestS3BlobStoreRoundTrip(t *testing.T) {
	ctx := context.Background()
	f, srv := newFakeS3(t)
	s := newTestS3(t, srv.URL)

	payload := []byte("evidence-bundle")
	info, err := s.Put(ctx, "t1/evidence.bundle", bytes.NewReader(payload), "application/octet-stream")
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if info.Size != int64(len(payload)) || info.ETag != awsv4.SHA256Hex(payload) {
		t.Fatalf("info = %+v", info)
	}
	if !strings.Contains(f.lastReq.Header.Get("Authorization"), "/us-east-1/s3/aws4_request") {
		t.Fatalf("Authorization scope = %q", f.lastReq.Header.Get("Authorization"))
	}

	rc, got, err := s.Get(ctx, "t1/evidence.bundle")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	raw, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(raw, payload) || got.Size != int64(len(payload)) {
		t.Fatalf("Get = %q (%+v)", raw, got)
	}
	if _, err := s.Stat(ctx, "t1/evidence.bundle"); err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if err := s.Delete(ctx, "t1/evidence.bundle"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := s.Stat(ctx, "t1/evidence.bundle"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Stat after delete = %v", err)
	}
	if err := s.Delete(ctx, "t1/evidence.bundle"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second Delete = %v", err)
	}
}

func TestS3BlobStoreKeyEscaping(t *testing.T) {
	s := newTestS3(t, "http://127.0.0.1:9000")
	u, err := s.objectURL("t1/a.b-c_d/e.bin")
	if err != nil {
		t.Fatalf("objectURL: %v", err)
	}
	if u != "http://127.0.0.1:9000/bucket/t1/a.b-c_d/e.bin" {
		t.Fatalf("objectURL = %q", u)
	}
	if _, err := s.objectURL("../escape"); err == nil {
		t.Fatal("traversal key accepted")
	}

	// Virtual-host addressing when the endpoint is a real hostname.
	vh, err := NewS3BlobStore(S3Config{
		Endpoint: "https://s3.eu-central-1.amazonaws.com", Region: "eu-central-1",
		Bucket: "bucket", AccessKey: "a", SecretKey: "s",
	})
	if err != nil {
		t.Fatalf("NewS3BlobStore: %v", err)
	}
	u, err = vh.objectURL("a/b")
	if err != nil {
		t.Fatalf("objectURL: %v", err)
	}
	if u != "https://bucket.s3.eu-central-1.amazonaws.com/a/b" {
		t.Fatalf("virtual-host objectURL = %q", u)
	}
}

func TestNewS3BlobStoreValidation(t *testing.T) {
	cases := []S3Config{
		{},
		{Endpoint: "::bad::", Bucket: "b", Region: "r", AccessKey: "a", SecretKey: "s"},
		{Endpoint: "http://x", Region: "r", AccessKey: "a", SecretKey: "s"},                 // no bucket
		{Endpoint: "http://x", Bucket: "b", AccessKey: "a", SecretKey: "s"},                 // no region
		{Endpoint: "http://x", Bucket: "b", Region: "r"},                                    // no creds
		{Endpoint: "http://x", Bucket: "../b", Region: "r", AccessKey: "a", SecretKey: "s"}, // bad bucket
	}
	for i, c := range cases {
		if _, err := NewS3BlobStore(c); err == nil {
			t.Errorf("case %d: invalid config accepted", i)
		}
	}
}
