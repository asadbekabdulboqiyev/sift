package main

// cmd_audit_tls.go - the opt-in TLS stage of `sift audit <url>`.
//
// audit never probes TLS unless --tls is given: an existing audit invocation
// must keep producing the same signed output. The probe is one bounded
// handshake (scanner.ScanSSL) that reports certificate, protocol and cipher
// weaknesses; every issue becomes a finding with a CWE, so the regulatory
// matrices can speak to it (CWE-295 certificate validation, CWE-326 key
// strength, CWE-327 broken crypto, CWE-298 expiry).

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"
	"syscall"

	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner"
)

// auditTLSEnabled reports whether the target speaks TLS at all: the stage is
// meaningful only for an https URL (or an explicit :443 port).
func auditTLSEnabled(target string) bool {
	trimmed := strings.TrimSpace(target)
	u, err := url.Parse(trimmed)
	if err != nil {
		return false
	}
	if strings.EqualFold(u.Scheme, "https") {
		return true
	}
	if u.Host != "" {
		return strings.HasSuffix(u.Host, ":443")
	}
	// "host:443" parses as scheme "host" + opaque "443".
	return strings.HasSuffix(trimmed, ":443") && !strings.Contains(trimmed, "://")
}

// auditTLSFinding maps one SSLResult issue to a stable finding: a prefixed ID,
// a severity and the CWE the compliance profiles match on.
func auditTLSFinding(issue string) certificate.Finding {
	sev, cwe, id := "medium", "CWE-295", "TLS-ISSUE"
	switch {
	case strings.Contains(issue, "certificate is not valid now"):
		sev, cwe, id = "high", "CWE-298", "TLS-CERT-NOT-VALID"
	case strings.Contains(issue, "certificate expires in"):
		sev, cwe, id = "low", "CWE-298", "TLS-CERT-EXPIRING"
	case strings.Contains(issue, "self-signed"):
		sev, cwe, id = "high", "CWE-295", "TLS-SELF-SIGNED"
	case strings.Contains(issue, "leaf certificate is a CA"):
		sev, cwe, id = "medium", "CWE-295", "TLS-LEAF-CA"
	case strings.Contains(issue, "does not match"):
		sev, cwe, id = "high", "CWE-295", "TLS-HOST-MISMATCH"
	case strings.Contains(issue, "weak certificate signature"):
		sev, cwe, id = "medium", "CWE-327", "TLS-WEAK-SIGNATURE"
	case strings.Contains(issue, "weak RSA key"):
		sev, cwe, id = "high", "CWE-326", "TLS-WEAK-KEY"
	case strings.Contains(issue, "is expired"):
		sev, cwe, id = "medium", "CWE-298", "TLS-CHAIN-EXPIRED"
	case strings.Contains(issue, "chain is not trusted"):
		sev, cwe, id = "high", "CWE-295", "TLS-UNTRUSTED-CHAIN"
	case strings.Contains(issue, "no peer certificates"):
		sev, cwe, id = "high", "CWE-295", "TLS-NO-CERT"
	case strings.Contains(issue, "weak TLS protocol"):
		sev, cwe, id = "medium", "CWE-327", "TLS-WEAK-PROTOCOL"
	case strings.Contains(issue, "insecure cipher"):
		sev, cwe, id = "medium", "CWE-327", "TLS-WEAK-CIPHER"
	case strings.Contains(issue, "handshake failed"):
		sev, cwe, id = "high", "CWE-295", "TLS-HANDSHAKE-FAILED"
	}
	return certificate.Finding{
		ID:         id,
		Severity:   sev,
		Title:      issue,
		Category:   "tls",
		CWE:        cwe,
		Confidence: "high",
	}
}

// runAuditTLS performs the TLS probe and returns its findings plus whether the
// stage ran. A target that cannot be reached at all is a skip, not a clean
// pass: nothing was measured.
func runAuditTLS(ctx context.Context, target string, control func(network, address string, c syscall.RawConn) error) ([]certificate.Finding, bool) {
	// The audit is an authorized assessment: verification is relaxed for this
	// one scan so the presented certificate is analyzed instead of aborting at
	// the handshake. An untrusted chain is still reported as a finding.
	scanner.AllowInsecureSSLForTarget(target)
	res := scanner.ScanSSLWithControl(ctx, target, control)
	if res == nil {
		return nil, false
	}
	if res.Version == "" && len(res.Issues) > 0 && strings.HasPrefix(res.Issues[0], "cannot connect") {
		fmt.Fprintf(os.Stderr, "          TLS stage skipped: %s\n", res.Issues[0])
		return nil, false
	}
	out := make([]certificate.Finding, 0, len(res.Issues))
	for _, issue := range res.Issues {
		f := auditTLSFinding(issue)
		f.URL = target
		f.Evidence = fmt.Sprintf("%s · %s · issued by %s", res.Version, res.Cipher, res.Issuer)
		if res.InsecureTLS {
			f.Evidence += " · certificate verification relaxed for this authorized scan"
		}
		out = append(out, f)
	}
	return out, true
}
