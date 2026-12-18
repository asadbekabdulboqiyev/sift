// Package awsv4 signs HTTP requests with AWS Signature Version 4.
//
// It is one dependency-free implementation shared by every AWS-facing client
// in this repository (KMS signing, S3 artifact storage), so the canonical
// request, the signing key derivation and the Authorization header are written
// and tested once.
//
// Sign signs the request as it stands: Host plus every header already on the
// request except Authorization, User-Agent and the hop-by-hop headers. Callers
// therefore set the headers they need covered (Content-Type, X-Amz-Target,
// X-Amz-Content-Sha256 for S3) before calling Sign, and Sign adds X-Amz-Date,
// X-Amz-Security-Token (when a session token is configured) and Authorization.
package awsv4

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Config carries the credentials and scope of one signing operation.
type Config struct {
	Region       string
	Service      string
	AccessKey    string
	SecretKey    string
	SessionToken string
	// Now overrides the clock in tests. Nil means time.Now.
	Now func() time.Time
}

// Validate reports whether the config can sign at all. Credentials are never
// echoed in the error.
func (c Config) Validate() error {
	switch {
	case c.Region == "":
		return errors.New("awsv4: region is required")
	case c.Service == "":
		return errors.New("awsv4: service is required")
	case c.AccessKey == "" || c.SecretKey == "":
		return errors.New("awsv4: access key and secret key are required")
	}
	return nil
}

// Sign adds the SigV4 headers to req. body is the exact request payload (nil
// for an empty body).
func Sign(req *http.Request, body []byte, cfg Config) error {
	return SignHashed(req, SHA256Hex(body), cfg)
}

// SignHashed is Sign when the caller already knows the hex SHA-256 of the
// payload (a streamed upload, for example) and must not buffer it again.
func SignHashed(req *http.Request, payloadHash string, cfg Config) error {
	if req == nil || req.URL == nil {
		return errors.New("awsv4: nil request")
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	if payloadHash == "" {
		return errors.New("awsv4: empty payload hash")
	}
	now := time.Now
	if cfg.Now != nil {
		now = cfg.Now
	}
	ts := now().UTC()
	amzDate := ts.Format("20060102T150405Z")
	dateStamp := ts.Format("20060102")

	req.Header.Set("X-Amz-Date", amzDate)
	if cfg.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", cfg.SessionToken)
	}

	host := req.URL.Host
	if req.Host != "" {
		host = req.Host
	}
	canonicalURI := req.URL.EscapedPath()
	if canonicalURI == "" {
		canonicalURI = "/"
	}

	// Collect the signed headers: host plus every header on the request that
	// is not the signature itself or agent noise.
	type hdr struct{ k, v string }
	headers := []hdr{{"host", host}}
	for k, vals := range req.Header {
		lk := strings.ToLower(k)
		switch lk {
		case "authorization", "user-agent":
			continue
		}
		if len(vals) == 0 {
			continue
		}
		headers = append(headers, hdr{lk, strings.Join(vals, ",")})
	}
	sort.Slice(headers, func(i, j int) bool { return headers[i].k < headers[j].k })

	var canonHeaders, signedHeaders strings.Builder
	for i, h := range headers {
		canonHeaders.WriteString(h.k)
		canonHeaders.WriteString(":")
		canonHeaders.WriteString(strings.Join(strings.Fields(h.v), " "))
		canonHeaders.WriteString("\n")
		if i > 0 {
			signedHeaders.WriteString(";")
		}
		signedHeaders.WriteString(h.k)
	}

	canonicalRequest := strings.Join([]string{
		req.Method,
		canonicalURI,
		canonicalQuery(req.URL.Query()),
		canonHeaders.String(),
		signedHeaders.String(),
		payloadHash,
	}, "\n")

	scope := dateStamp + "/" + cfg.Region + "/" + cfg.Service + "/aws4_request"
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		SHA256Hex([]byte(canonicalRequest)),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+cfg.SecretKey), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(cfg.Region))
	kService := hmacSHA256(kRegion, []byte(cfg.Service))
	kSigning := hmacSHA256(kService, []byte("aws4_request"))
	signature := hex.EncodeToString(hmacSHA256(kSigning, []byte(stringToSign)))

	req.Header.Set("Authorization", fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		cfg.AccessKey, scope, signedHeaders.String(), signature))
	return nil
}

// canonicalQuery sorts query parameters by key and then value, as SigV4
// requires (url.Values.Encode sorts keys but keeps insertion order per key).
func canonicalQuery(q url.Values) string {
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	first := true
	for _, k := range keys {
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			if !first {
				b.WriteString("&")
			}
			first = false
			b.WriteString(uriEncode(k))
			b.WriteString("=")
			b.WriteString(uriEncode(v))
		}
	}
	return b.String()
}

// uriEncode implements the SigV4 encoding rules (unreserved characters kept).
func uriEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9',
			c == '-', c == '.', c == '_', c == '~':
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// SHA256Hex returns the lowercase hex SHA-256 of b.
func SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}
