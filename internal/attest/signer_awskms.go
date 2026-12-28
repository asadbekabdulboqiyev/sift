package attest

// signer_awskms.go — AWS KMS backend for Signer.
//
// KMS holds the private key in an HSM-managed key; Sift sends the digest and
// receives a signature. The client is a small, explicit SigV4 implementation
// over net/http, so no AWS SDK (and none of its transitive dependencies) is
// added to the build.
//
// Configuration:
//
//	awskms://<key-id>?region=<region>&alg=<SigningAlgorithm>
//
//	<key-id> may be a key id, an ARN, or alias/<name>.
//	AWS_REGION / AWS_DEFAULT_REGION  region when the query has none
//	AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN  credentials
//
// Supported KMS signing algorithms are whatever the key allows; the default
// is ECDSA_SHA_256. The digest is sent with MessageType=DIGEST, so KMS signs
// the SHA-256 output as-is.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/awsv4"
)

// AWSKMSConfig configures the KMS backend.
type AWSKMSConfig struct {
	Region           string
	KeyID            string
	SigningAlgorithm string
	AccessKey        string
	SecretKey        string
	SessionToken     string
	// Endpoint overrides the KMS URL (tests, FIPS endpoints, VPC endpoints).
	Endpoint   string
	HTTPClient *http.Client
	// Now overrides the clock in tests.
	Now func() time.Time
}

// AWSKMSSigner signs through AWS KMS.
type AWSKMSSigner struct {
	cfg AWSKMSConfig

	mu    sync.Mutex
	pub   crypto.PublicKey
	keyID string
}

const (
	kmsTargetPrefix = "TrentService"
	kmsJSONType     = "application/x-amz-json-1.1"
)

// NewAWSKMSSigner validates cfg and returns the signer.
func NewAWSKMSSigner(cfg AWSKMSConfig) (*AWSKMSSigner, error) {
	if strings.TrimSpace(cfg.KeyID) == "" {
		return nil, errors.New("attest: aws kms signer: key id is required")
	}
	if strings.TrimSpace(cfg.Region) == "" {
		return nil, errors.New("attest: aws kms signer: region is required")
	}
	if cfg.AccessKey == "" || cfg.SecretKey == "" {
		return nil, errors.New("attest: aws kms signer: AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY are required")
	}
	if cfg.SigningAlgorithm == "" {
		cfg.SigningAlgorithm = "ECDSA_SHA_256"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = newBackendHTTPClient()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Endpoint == "" {
		cfg.Endpoint = "https://kms." + cfg.Region + ".amazonaws.com/"
	}
	return &AWSKMSSigner{cfg: cfg}, nil
}

func (s *AWSKMSSigner) call(ctx context.Context, target string, payload any) ([]byte, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("attest: aws kms signer: encode request: %w", err)
	}
	u, err := url.Parse(s.cfg.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("attest: aws kms signer: bad endpoint: %w", err)
	}
	// #nosec G704 -- the endpoint is operator configuration (AWSKMS endpoint), not user input.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("attest: aws kms signer: build request: %w", err)
	}
	req.Header.Set("Content-Type", kmsJSONType)
	req.Header.Set("X-Amz-Target", kmsTargetPrefix+"."+target)
	if err := awsv4.Sign(req, body, awsv4.Config{
		Region:       s.cfg.Region,
		Service:      "kms",
		AccessKey:    s.cfg.AccessKey,
		SecretKey:    s.cfg.SecretKey,
		SessionToken: s.cfg.SessionToken,
		Now:          s.cfg.Now,
	}); err != nil {
		return nil, fmt.Errorf("attest: aws kms signer: sign request: %w", err)
	}
	// #nosec G704 -- the endpoint is operator configuration (AWSKMS endpoint), not user input.
	resp, err := s.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("attest: aws kms signer: request failed: %w", err)
	}
	raw, rerr := readBoundedBody(resp, 1<<20)
	if rerr != nil {
		return nil, fmt.Errorf("attest: aws kms signer: read response: %w", rerr)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		// AWS error bodies carry __type/message, no credentials.
		var e struct {
			Type    string `json:"__type"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(raw, &e)
		return nil, fmt.Errorf("attest: aws kms signer: %s returned HTTP %d: %s %s", target, resp.StatusCode, e.Type, e.Message)
	}
	return raw, nil
}

// Sign sends the digest to KMS Sign.
func (s *AWSKMSSigner) Sign(ctx context.Context, digest []byte) ([]byte, error) {
	if len(digest) == 0 {
		return nil, errors.New("attest: aws kms signer: empty digest")
	}
	raw, err := s.call(ctx, "Sign", map[string]any{
		"KeyId":            s.cfg.KeyID,
		"Message":          base64.StdEncoding.EncodeToString(digest),
		"MessageType":      "DIGEST",
		"SigningAlgorithm": s.cfg.SigningAlgorithm,
	})
	if err != nil {
		return nil, err
	}
	var out struct {
		Signature string `json:"Signature"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("attest: aws kms signer: decode response: %w", err)
	}
	if out.Signature == "" {
		return nil, errors.New("attest: aws kms signer: response carries no signature")
	}
	sig, err := base64.StdEncoding.DecodeString(out.Signature)
	if err != nil {
		return nil, fmt.Errorf("attest: aws kms signer: decode signature: %w", err)
	}
	if len(sig) == 0 {
		return nil, errors.New("attest: aws kms signer: empty signature")
	}
	return sig, nil
}

// Prime fetches and caches the KMS public key.
func (s *AWSKMSSigner) Prime(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pub != nil {
		return nil
	}
	raw, err := s.call(ctx, "GetPublicKey", map[string]any{"KeyId": s.cfg.KeyID})
	if err != nil {
		return err
	}
	var out struct {
		PublicKey string `json:"PublicKey"`
		KeyID     string `json:"KeyId"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return fmt.Errorf("attest: aws kms signer: decode key response: %w", err)
	}
	der, err := base64.StdEncoding.DecodeString(out.PublicKey)
	if err != nil {
		return fmt.Errorf("attest: aws kms signer: decode public key: %w", err)
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return fmt.Errorf("attest: aws kms signer: parse public key: %w", err)
	}
	switch pub.(type) {
	case *rsa.PublicKey, *ecdsa.PublicKey, ed25519.PublicKey:
	default:
		return fmt.Errorf("attest: aws kms signer: unsupported key type %T", pub)
	}
	s.pub = pub
	s.keyID = KeyIDFor(pub)
	return nil
}

// PublicKey returns the cached public key (nil until Prime succeeds).
func (s *AWSKMSSigner) PublicKey() crypto.PublicKey {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pub
}

// KeyID returns the cached key id ("" until Prime succeeds).
func (s *AWSKMSSigner) KeyID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.keyID
}

// AWSKMSResolver resolves awskms:// refs using the environment.
type AWSKMSResolver struct {
	// Getenv overrides os.Getenv in tests.
	Getenv func(string) string
	// HTTPClient overrides the default client in tests.
	HTTPClient *http.Client
	// Now overrides the clock in tests.
	Now func() time.Time
}

func (r *AWSKMSResolver) getenv(k string) string {
	if r.Getenv != nil {
		return r.Getenv(k)
	}
	return os.Getenv(k)
}

// Resolve parses <key-id>?region=&alg=, builds the signer and primes its
// public key so a resolved Signer is immediately usable.
func (r *AWSKMSResolver) Resolve(ctx context.Context, ref string) (Signer, error) {
	keyID, query, err := splitRefQuery(ref)
	if err != nil {
		return nil, fmt.Errorf("attest: aws kms ref: %w", err)
	}
	if keyID == "" {
		return nil, errors.New("attest: aws kms ref names no key (want awskms://<key-id>?region=<region>)")
	}
	region := query.Get("region")
	if region == "" {
		region = r.getenv("AWS_REGION")
	}
	if region == "" {
		region = r.getenv("AWS_DEFAULT_REGION")
	}
	s, err := NewAWSKMSSigner(AWSKMSConfig{
		Region:           region,
		KeyID:            keyID,
		SigningAlgorithm: query.Get("alg"),
		AccessKey:        r.getenv("AWS_ACCESS_KEY_ID"),
		SecretKey:        r.getenv("AWS_SECRET_ACCESS_KEY"),
		SessionToken:     r.getenv("AWS_SESSION_TOKEN"),
		Endpoint:         query.Get("endpoint"),
		HTTPClient:       r.HTTPClient,
		Now:              r.Now,
	})
	if err != nil {
		return nil, err
	}
	if err := s.Prime(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// splitRefQuery splits "path?key=value" without forcing a URL parser on
// key ids that contain characters a URL would treat specially.
func splitRefQuery(ref string) (string, url.Values, error) {
	path, rawQuery, _ := strings.Cut(ref, "?")
	values := url.Values{}
	if rawQuery != "" {
		v, err := url.ParseQuery(rawQuery)
		if err != nil {
			return "", nil, err
		}
		values = v
	}
	return strings.Trim(path, "/"), values, nil
}
