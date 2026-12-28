package storage

// s3.go — S3-compatible artifact storage (AWS S3, MinIO, any S3 API).
//
// Requests are signed with the shared awsv4 implementation. Uploads spool to a
// temp file first so the payload hash and the Content-Length are known before
// signing (S3 single-shot PUT needs both) and so a huge PCAP is never held in
// memory. Works against AWS (virtual-host style) and MinIO (path style).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/awsv4"
)

// S3Config configures the S3 backend.
type S3Config struct {
	// Endpoint is the service URL, e.g. https://s3.eu-central-1.amazonaws.com
	// or http://127.0.0.1:9000 for MinIO.
	Endpoint     string
	Region       string
	Bucket       string
	AccessKey    string
	SecretKey    string
	SessionToken string
	// PathStyle uses endpoint/bucket/key (MinIO, local endpoints). It is also
	// forced when the endpoint is an IP address or localhost, where
	// virtual-host addressing cannot work.
	PathStyle  bool
	HTTPClient *http.Client
}

// S3BlobStore stores artifacts in an S3-compatible bucket.
type S3BlobStore struct {
	cfg    S3Config
	client *http.Client
}

// NewS3BlobStore validates cfg.
func NewS3BlobStore(cfg S3Config) (*S3BlobStore, error) {
	if strings.TrimSpace(cfg.Endpoint) == "" {
		return nil, errors.New("storage: s3 endpoint is required")
	}
	u, err := url.Parse(cfg.Endpoint)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("storage: invalid s3 endpoint %q", cfg.Endpoint)
	}
	if !ValidSegment(cfg.Bucket) {
		return nil, fmt.Errorf("%w: s3 bucket %q", ErrInvalidKey, cfg.Bucket)
	}
	if cfg.Region == "" || cfg.AccessKey == "" || cfg.SecretKey == "" {
		return nil, errors.New("storage: s3 region, access key and secret key are required")
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 60 * time.Second}
	}
	return &S3BlobStore{cfg: cfg, client: cfg.HTTPClient}, nil
}

// pathStyle reports whether endpoint/bucket/key addressing is used.
func (s *S3BlobStore) pathStyle() bool {
	if s.cfg.PathStyle {
		return true
	}
	u, err := url.Parse(s.cfg.Endpoint)
	if err != nil {
		return true
	}
	host := u.Hostname()
	if host == "localhost" {
		return true
	}
	return net.ParseIP(host) != nil
}

// objectURL builds the escaped object URL for key.
func (s *S3BlobStore) objectURL(key string) (string, error) {
	if !ValidBlobKey(key) {
		return "", fmt.Errorf("%w: blob key %q", ErrInvalidKey, key)
	}
	u, err := url.Parse(strings.TrimRight(s.cfg.Endpoint, "/"))
	if err != nil {
		return "", err
	}
	segs := strings.Split(key, "/")
	for i, seg := range segs {
		segs[i] = url.PathEscape(seg)
	}
	escaped := strings.Join(segs, "/")
	if s.pathStyle() {
		u.Path = "/" + s.cfg.Bucket + "/" + escaped
	} else {
		u.Host = s.cfg.Bucket + "." + u.Host
		u.Path = "/" + escaped
	}
	return u.String(), nil
}

func (s *S3BlobStore) sign(req *http.Request, payloadHash string) error {
	return awsv4.SignHashed(req, payloadHash, awsv4.Config{
		Region:       s.cfg.Region,
		Service:      "s3",
		AccessKey:    s.cfg.AccessKey,
		SecretKey:    s.cfg.SecretKey,
		SessionToken: s.cfg.SessionToken,
	})
}

// readBoundedBody reads at most limit bytes of a response body.
func readBoundedBody(resp *http.Response, limit int64) ([]byte, error) {
	defer func() { _ = resp.Body.Close() }()
	buf, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(buf)) > limit {
		return nil, errors.New("storage: response body too large")
	}
	return buf, nil
}

// statusError turns a non-2xx response into a short error that carries the
// code and nothing secret.
func statusError(op, key string, resp *http.Response) error {
	raw, _ := readBoundedBody(resp, 4096)
	msg := strings.TrimSpace(string(raw))
	if len(msg) > 200 {
		msg = msg[:200]
	}
	return fmt.Errorf("storage: s3 %s %q: HTTP %d %s", op, key, resp.StatusCode, msg)
}

// Put uploads r under key.
func (s *S3BlobStore) Put(ctx context.Context, key string, r io.Reader, contentType string) (BlobInfo, error) {
	if r == nil {
		return BlobInfo{}, errors.New("storage: nil blob reader")
	}
	u, err := s.objectURL(key)
	if err != nil {
		return BlobInfo{}, err
	}
	// Spool to a temp file: the hash and length must be known before signing.
	tmp, err := os.CreateTemp("", "sift-s3-put-*")
	if err != nil {
		return BlobInfo{}, err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), r)
	if err != nil {
		_ = tmp.Close()
		return BlobInfo{}, fmt.Errorf("storage: spool upload: %w", err)
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		_ = tmp.Close()
		return BlobInfo{}, err
	}
	defer func() { _ = tmp.Close() }()
	sum := hex.EncodeToString(h.Sum(nil))

	if contentType == "" {
		contentType = "application/octet-stream"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, tmp)
	if err != nil {
		return BlobInfo{}, err
	}
	req.ContentLength = n
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("X-Amz-Content-Sha256", sum)
	// The payload hash is the file's digest, computed while spooling; the body
	// is never buffered again.
	if err := s.sign(req, sum); err != nil {
		return BlobInfo{}, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return BlobInfo{}, fmt.Errorf("storage: s3 put: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		err := statusError("put", key, resp)
		_ = resp.Body.Close()
		return BlobInfo{}, err
	}
	_ = resp.Body.Close()
	return BlobInfo{Key: key, Size: n, ContentType: contentType, ETag: sum, ModTime: time.Now().UTC()}, nil
}

// Get downloads an artifact.
func (s *S3BlobStore) Get(ctx context.Context, key string) (io.ReadCloser, BlobInfo, error) {
	u, err := s.objectURL(key)
	if err != nil {
		return nil, BlobInfo{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, BlobInfo{}, err
	}
	emptyHash := awsv4.SHA256Hex(nil)
	req.Header.Set("X-Amz-Content-Sha256", emptyHash)
	if err := s.sign(req, emptyHash); err != nil {
		return nil, BlobInfo{}, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, BlobInfo{}, fmt.Errorf("storage: s3 get: %w", err)
	}
	if resp.StatusCode == http.StatusNotFound {
		_ = resp.Body.Close()
		return nil, BlobInfo{}, ErrNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		err := statusError("get", key, resp)
		_ = resp.Body.Close()
		return nil, BlobInfo{}, err
	}
	info := BlobInfo{Key: key, Size: resp.ContentLength, ContentType: resp.Header.Get("Content-Type"), ETag: strings.Trim(resp.Header.Get("ETag"), "\"")}
	if lm := resp.Header.Get("Last-Modified"); lm != "" {
		if ts, perr := http.ParseTime(lm); perr == nil {
			info.ModTime = ts
		}
	}
	return resp.Body, info, nil
}

// Stat returns metadata without reading the body.
func (s *S3BlobStore) Stat(ctx context.Context, key string) (BlobInfo, error) {
	u, err := s.objectURL(key)
	if err != nil {
		return BlobInfo{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, u, nil)
	if err != nil {
		return BlobInfo{}, err
	}
	emptyHash := awsv4.SHA256Hex(nil)
	req.Header.Set("X-Amz-Content-Sha256", emptyHash)
	if err := s.sign(req, emptyHash); err != nil {
		return BlobInfo{}, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return BlobInfo{}, fmt.Errorf("storage: s3 head: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return BlobInfo{}, ErrNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return BlobInfo{}, fmt.Errorf("storage: s3 head %q: HTTP %d", key, resp.StatusCode)
	}
	return BlobInfo{Key: key, Size: resp.ContentLength, ContentType: resp.Header.Get("Content-Type"), ETag: strings.Trim(resp.Header.Get("ETag"), "\"")}, nil
}

// Delete removes an artifact.
func (s *S3BlobStore) Delete(ctx context.Context, key string) error {
	u, err := s.objectURL(key)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, u, nil)
	if err != nil {
		return err
	}
	emptyHash := awsv4.SHA256Hex(nil)
	req.Header.Set("X-Amz-Content-Sha256", emptyHash)
	if err := s.sign(req, emptyHash); err != nil {
		return err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("storage: s3 delete: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return ErrNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("storage: s3 delete %q: HTTP %d", key, resp.StatusCode)
	}
	return nil
}
