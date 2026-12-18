package attest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeKMS serves the two KMS JSON endpoints used by the signer, backed by a
// real ECDSA P-256 key so the returned signature verifies.
type fakeKMS struct {
	priv      *ecdsa.PrivateKey
	der       []byte
	requests  atomic.Int64
	failError bool
	// lastAuth captures the Authorization header for cross-checks.
	lastAuth atomic.Value
	lastBody atomic.Value
}

func newFakeKMS(t *testing.T) (*fakeKMS, *httptest.Server) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	f := &fakeKMS{priv: priv, der: der}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.requests.Add(1)
		f.lastAuth.Store(r.Header.Get("Authorization"))
		body, _ := io.ReadAll(r.Body)
		f.lastBody.Store(string(body))
		if f.failError {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"__type":"InvalidSignatureException","message":"bad request"}`))
			return
		}
		switch r.Header.Get("X-Amz-Target") {
		case "TrentService.GetPublicKey":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"KeyId":     "test-key",
				"PublicKey": base64.StdEncoding.EncodeToString(f.der),
			})
		case "TrentService.Sign":
			var req struct {
				Message     string `json:"Message"`
				MessageType string `json:"MessageType"`
			}
			if err := json.Unmarshal(body, &req); err != nil || req.MessageType != "DIGEST" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			digest, err := base64.StdEncoding.DecodeString(req.Message)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			sig, err := ecdsa.SignASN1(rand.Reader, f.priv, digest)
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"KeyId":     "test-key",
				"Signature": base64.StdEncoding.EncodeToString(sig),
			})
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(srv.Close)
	return f, srv
}

func kmsTestConfig(srvURL string, now time.Time) AWSKMSConfig {
	return AWSKMSConfig{
		Region:           "eu-central-1",
		KeyID:            "alias/sift-signing",
		AccessKey:        "AKIDEXAMPLE",
		SecretKey:        "test-secret-key",
		Endpoint:         srvURL,
		SigningAlgorithm: "ECDSA_SHA_256",
		Now:              func() time.Time { return now },
	}
}

func TestAWSKMSSignerSignAndPrime(t *testing.T) {
	f, srv := newFakeKMS(t)
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	s, err := NewAWSKMSSigner(kmsTestConfig(srv.URL, now))
	if err != nil {
		t.Fatalf("NewAWSKMSSigner: %v", err)
	}
	if err := s.Prime(context.Background()); err != nil {
		t.Fatalf("Prime: %v", err)
	}
	pub, ok := s.PublicKey().(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("PublicKey type = %T, want *ecdsa.PublicKey", s.PublicKey())
	}
	if s.KeyID() != KeyIDFor(pub) || s.KeyID() == "" {
		t.Fatal("KeyID does not match the fetched public key")
	}
	before := f.requests.Load()
	if err := s.Prime(context.Background()); err != nil {
		t.Fatalf("Prime (cached): %v", err)
	}
	if f.requests.Load() != before {
		t.Fatal("Prime hit KMS although the key was cached")
	}

	digest := Digest([]byte("signed audit"))
	sig, err := s.Sign(context.Background(), digest)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if !ecdsa.VerifyASN1(&f.priv.PublicKey, digest, sig) {
		t.Fatal("KMS signature does not verify against the fetched public key")
	}
}

// sigV4Independent recomputes the SigV4 Authorization header with an
// implementation written separately from signAWSV4 (sorted headers via
// sort.Strings, explicit slices), so a bug would have to be mirrored twice.
func sigV4Independent(method, host, path, contentType, amzDate, target, sessionToken, accessKey, secretKey, region string, body []byte) string {
	payload := sha256.Sum256(body)
	headerMap := map[string]string{
		"content-type": contentType,
		"host":         host,
		"x-amz-date":   amzDate,
		"x-amz-target": target,
	}
	if sessionToken != "" {
		headerMap["x-amz-security-token"] = sessionToken
	}
	names := make([]string, 0, len(headerMap))
	for k := range headerMap {
		names = append(names, k)
	}
	sort.Strings(names)
	var ch strings.Builder
	for _, n := range names {
		ch.WriteString(n + ":" + headerMap[n] + "\n")
	}
	canonical := method + "\n" + path + "\n\n" + ch.String() + "\n" + strings.Join(names, ";") + "\n" + hex.EncodeToString(payload[:])
	date := amzDate[:8]
	scope := date + "/" + region + "/kms/aws4_request"
	sts := sha256.Sum256([]byte(canonical))
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(sts[:])
	k := testHMAC([]byte("AWS4"+secretKey), []byte(date))
	k = testHMAC(k, []byte(region))
	k = testHMAC(k, []byte("kms"))
	k = testHMAC(k, []byte("aws4_request"))
	return "AWS4-HMAC-SHA256 Credential=" + accessKey + "/" + scope + ", SignedHeaders=" + strings.Join(names, ";") + ", Signature=" + hex.EncodeToString(testHMAC(k, []byte(toSign)))
}

// testHMAC is the test's own HMAC-SHA256, independent of the package code.
func testHMAC(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

func TestAWSKMSSignerSigV4MatchesIndependentImplementation(t *testing.T) {
	f, srv := newFakeKMS(t)
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	cfg := kmsTestConfig(srv.URL, now)
	s, err := NewAWSKMSSigner(cfg)
	if err != nil {
		t.Fatalf("NewAWSKMSSigner: %v", err)
	}
	if _, err := s.Sign(context.Background(), Digest([]byte("x"))); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	// The signer's own request body is what the mock stored; recompute from it.
	body := []byte(f.lastBody.Load().(string))
	host := strings.TrimPrefix(srv.URL, "http://")
	want := sigV4Independent(http.MethodPost, host, "/", kmsJSONType,
		now.Format("20060102T150405Z"), kmsTargetPrefix+".Sign", "", cfg.AccessKey, cfg.SecretKey, cfg.Region, body)
	got := f.lastAuth.Load().(string)
	if got != want {
		t.Fatalf("Authorization mismatch\n got: %s\nwant: %s", got, want)
	}
}

func TestAWSKMSSignerSessionTokenSigned(t *testing.T) {
	f, srv := newFakeKMS(t)
	cfg := kmsTestConfig(srv.URL, time.Now())
	cfg.SessionToken = "session-token-value"
	s, err := NewAWSKMSSigner(cfg)
	if err != nil {
		t.Fatalf("NewAWSKMSSigner: %v", err)
	}
	if _, err := s.Sign(context.Background(), Digest([]byte("x"))); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	auth := f.lastAuth.Load().(string)
	if !strings.Contains(auth, "x-amz-security-token") {
		t.Fatalf("SignedHeaders do not include the session token: %s", auth)
	}
}

func TestAWSKMSSignerFailsClosed(t *testing.T) {
	f, srv := newFakeKMS(t)
	f.failError = true
	s, err := NewAWSKMSSigner(kmsTestConfig(srv.URL, time.Now()))
	if err != nil {
		t.Fatalf("NewAWSKMSSigner: %v", err)
	}
	if err := s.Prime(context.Background()); err == nil {
		t.Fatal("Prime on HTTP 400 succeeded")
	}
	_, serr := s.Sign(context.Background(), Digest([]byte("x")))
	if serr == nil {
		t.Fatal("Sign on HTTP 400 succeeded")
	}
	if !strings.Contains(serr.Error(), "InvalidSignatureException") {
		t.Fatalf("error does not carry the AWS error type: %v", serr)
	}
	if strings.Contains(serr.Error(), "test-secret-key") || strings.Contains(serr.Error(), "AKIDEXAMPLE") {
		t.Fatal("error message leaks credentials")
	}
	if _, err := s.Sign(context.Background(), nil); err == nil {
		t.Fatal("Sign accepted an empty digest")
	}
}

func TestAWSKMSResolver(t *testing.T) {
	_, srv := newFakeKMS(t)
	env := map[string]string{
		"AWS_REGION":            "us-east-1",
		"AWS_ACCESS_KEY_ID":     "AKIDEXAMPLE",
		"AWS_SECRET_ACCESS_KEY": "secret",
	}
	r := &AWSKMSResolver{Getenv: func(k string) string { return env[k] }}
	s, err := r.Resolve(context.Background(), "alias/sift?region=eu-west-1&endpoint="+srv.URL)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	ks := s.(*AWSKMSSigner)
	if ks.cfg.Region != "eu-west-1" || ks.cfg.KeyID != "alias/sift" || ks.cfg.SigningAlgorithm != "ECDSA_SHA_256" {
		t.Fatalf("resolved config = %+v", ks.cfg)
	}

	// Region falls back to the environment.
	s2, err := r.Resolve(context.Background(), "arn:aws:kms:us-east-1:1:key/abc?endpoint="+srv.URL)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if s2.(*AWSKMSSigner).cfg.Region != "us-east-1" {
		t.Fatal("region did not fall back to AWS_REGION")
	}

	if _, err := r.Resolve(context.Background(), ""); err == nil {
		t.Fatal("empty awskms ref resolved without error")
	}
}

func TestNewAWSKMSSignerValidation(t *testing.T) {
	base := AWSKMSConfig{Region: "r", KeyID: "k", AccessKey: "a", SecretKey: "s"}
	cases := []AWSKMSConfig{
		{},
		{KeyID: "k", AccessKey: "a", SecretKey: "s"},  // no region
		{Region: "r", AccessKey: "a", SecretKey: "s"}, // no key
		{Region: "r", KeyID: "k"},                     // no credentials
	}
	for i, c := range cases {
		if _, err := NewAWSKMSSigner(c); err == nil {
			t.Fatalf("case %d: NewAWSKMSSigner accepted %+v", i, c)
		}
	}
	if _, err := NewAWSKMSSigner(base); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
}
