package authz

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	DomainProofPath      = "/.well-known/sift-verify.txt"
	DomainProofDNSPrefix = "_sift-verify."
	DomainProofValue     = "sift-authorized=true" // legacy constant; verification requires host-specific token
)

// DomainProofToken is the deterministic token a domain owner can publish.
// It binds proof to host without any founder-issued secret.
func DomainProofToken(host string) string {
	h := normalizeHost(host)
	sum := sha256.Sum256([]byte("sift-domain-proof-v1\x00" + h))
	return hex.EncodeToString(sum[:16])
}

func normalizeHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimSuffix(h, ".")
	if strings.Contains(h, ":") {
		if hh, _, err := net.SplitHostPort(h); err == nil {
			h = hh
		}
	}
	return h
}

// VerifyDomainOwnershipProof checks HTTPS .well-known file then DNS TXT.
// It returns nil when proof is valid.
func VerifyDomainOwnershipProof(ctx context.Context, target string) error {
	u, err := url.Parse(strings.TrimSpace(target))
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid target URL")
	}
	host := normalizeHost(u.Hostname())
	if host == "" {
		return fmt.Errorf("invalid target host")
	}

	token := DomainProofToken(host)
	if err := checkWellKnown(ctx, target, host, token); err == nil {
		return nil
	}
	if err := checkDNSTXT(ctx, host, token); err == nil {
		return nil
	}
	return fmt.Errorf("%s", DomainProofInstructions(host, token))
}

func checkWellKnown(ctx context.Context, rawTarget, host, token string) error {
	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	urls := []string{}
	// Prefer the exact target origin first (supports explicit ports).
	if u, err := url.Parse(strings.TrimSpace(rawTarget)); err == nil && u.Scheme != "" && u.Host != "" {
		urls = append(urls, u.Scheme+"://"+u.Host+DomainProofPath)
	}
	urls = append(urls,
		"https://"+host+DomainProofPath,
		"http://"+host+DomainProofPath, // fallback for local/non-TLS dev; still self-serve
	)
	seen := map[string]bool{}
	for _, endpoint := range urls {
		if seen[endpoint] {
			continue
		}
		seen[endpoint] = true
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			continue
		}
		if proofBodyMatchesToken(body, token) {
			return nil
		}
	}
	return fmt.Errorf("no valid .well-known proof")
}

func checkDNSTXT(ctx context.Context, host, token string) error {
	name := DomainProofDNSPrefix + host
	recs, err := net.DefaultResolver.LookupTXT(ctx, name)
	if err != nil || len(recs) == 0 {
		return fmt.Errorf("no dns txt proof")
	}
	want := strings.ToLower(strings.TrimSpace(token))
	for _, r := range recs {
		v := strings.ToLower(strings.TrimSpace(r))
		if v == want || v == "sift-verify="+want {
			return nil
		}
	}
	return fmt.Errorf("dns txt mismatch")
}

func proofBodyMatchesToken(body []byte, token string) bool {
	want := strings.ToLower(strings.TrimSpace(token))
	if want == "" {
		return false
	}
	// Accept exact token or exact sift-verify=<token> as the full body or as a single line.
	text := strings.TrimSpace(strings.ToLower(string(body)))
	if text == want || text == "sift-verify="+want {
		return true
	}
	for _, line := range strings.Split(strings.ReplaceAll(string(body), "\r\n", "\n"), "\n") {
		v := strings.ToLower(strings.TrimSpace(line))
		if v == want || v == "sift-verify="+want {
			return true
		}
	}
	return false
}

// DomainProofInstructions returns human-readable domain ownership proof steps.
func DomainProofInstructions(host, token string) string {
	return fmt.Sprintf(
		"Target %s is a public external host. Sift requires self-serve domain ownership proof before active testing.\n"+
			"Add ONE of the following (no founder approval needed):\n"+
			"1) HTTPS file: https://%s%s\n"+
			"   Content (exact): %s\n"+
			"2) DNS TXT record: %s%s\n"+
			"   Value (exact): %s\n"+
			"After adding proof, verify with: Sift authorize check-domain --url https://%s\n"+
			"Loopback/private RFC1918 targets and --passive scans are free and do not require proof.",
		host, host, DomainProofPath, token, DomainProofDNSPrefix, host, token, host,
	)
}
