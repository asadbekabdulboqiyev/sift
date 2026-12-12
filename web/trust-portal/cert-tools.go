//go:build ignore

// cert-tools.go — generate and verify the certificate fixtures used by the
// Go<=>JS parity check of web/trust-portal/certificate.mjs.
//
// It is a benchmark instrument, not part of the module (the `ignore` build tag
// keeps it out of go vet/build). Run it explicitly:
//
//	go run web/trust-portal/cert-tools.go gen web/trust-portal/sample/certificates
//	go run web/trust-portal/cert-tools.go verify web/trust-portal/sample/certificates/*.json
//	go run web/trust-portal/cert-tools.go payload web/trust-portal/sample/certificates/genuine.json
//
// `gen` uses the certificate package's own Issue (render, bind, sign), so the
// fixtures are real ss-cert/v3 certificates. The tampered variants are edits on
// top of that signed document; both verifiers must reject them for the reason
// the file name states.

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
	"github.com/asadbekabdulboqiyev/sift/internal/issuer"
	"github.com/asadbekabdulboqiyev/sift/internal/revocation"
)

func fixedKeypair(seed byte) *attest.Keypair {
	s := bytes.Repeat([]byte{seed}, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(s)
	pub := priv.Public().(ed25519.PublicKey)
	return &attest.Keypair{Private: priv, Public: pub}
}

func sampleAssessment() certificate.Assessment {
	findings := []certificate.Finding{
		{
			ID: "F-001", Severity: "critical", Title: "SQL injection in checkout",
			Evidence: "id=1' OR '1'='1", URL: "https://demo.sift.dev/api/checkout",
			Category: "injection", Parameter: "id", CWE: "CWE-89", Confidence: "high",
			Impact: "read and write access to the orders table", Remediation: "use parameterized queries",
			PoC:        "curl 'https://demo.sift.dev/api/checkout?id=1%27%20OR%20%271%27%3D%271'",
			References: []string{"https://owasp.org/www-community/attacks/SQL_Injection", "https://cwe.mitre.org/data/definitions/89.html"},
		},
		{ID: "F-002", Severity: "high", Title: "Reflected XSS in search", URL: "https://demo.sift.dev/search", Parameter: "q", CWE: "CWE-79", Confidence: "high"},
		{ID: "F-003", Severity: "high", Title: "Missing HSTS header", URL: "https://demo.sift.dev/", Category: "headers", Confidence: "medium"},
		{ID: "F-004", Severity: "medium", Title: "Directory listing enabled", URL: "https://demo.sift.dev/assets/", Category: "misconfig"},
		{ID: "F-005", Severity: "info", Title: "Server banner discloses version", URL: "https://demo.sift.dev/", Category: "fingerprint"},
	}
	return certificate.Assessment{
		Tool: "Sift", ToolVersion: "1.4.0-demo",
		Target: "https://demo.sift.dev/api/checkout", Scope: "web application",
		Started: "2026-12-01T09:20:00Z", Ended: "2026-12-01T09:20:12Z", Duration: "12s",
		RiskScore: 34, Grade: "B", Verdict: "MODERATE",
		Counts:    certificate.Counts{Critical: 1, High: 2, Medium: 1, Low: 0, Info: 1},
		OWASPPass: 7, Profile: "templates",
		Findings:   findings,
		Compliance: []certificate.ComplianceResult{{Framework: "OWASP ASVS", ID: "V5.3.4", Title: "Output encoding", Status: "PASS"}, {Framework: "PCI DSS", ID: "6.5.1", Title: "Injection flaws", Status: "FAIL"}},
		Covered:    []string{"sqli", "xss", "headers", "tls"},
		Capacity:   &certificate.Capacity{Source: "load test", Measured: true, MaxSafeRPS: 1234.5, CrashRPS: 2000, CrashUsers: 50, Verdict: "capacity measured"},
		Issuer:     "Sift Demo Issuer", SignedAt: "2026-12-01T09:30:00Z",
	}
}

func load(path string) certificate.Certificate {
	raw, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	var c certificate.Certificate
	if err := json.Unmarshal(raw, &c); err != nil {
		panic(err)
	}
	return c
}

func save(path string, c certificate.Certificate) {
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		panic(err)
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		panic(err)
	}
	fmt.Println("wrote", path)
}

func writeJSON(path string, v any) {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(path, append(raw, '\n'), 0o600); err != nil {
		panic(err)
	}
	fmt.Println("wrote", path)
}

func flipHex(s string) string {
	if s == "" {
		return "0"
	}
	if s[0] != 'f' {
		return "f" + s[1:]
	}
	return "0" + s[1:]
}

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: cert-tools.go gen|verify|payload <path...>")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "gen":
		dir := os.Args[2]
		if err := os.MkdirAll(dir, 0o750); err != nil {
			panic(err)
		}
		kp := fixedKeypair(0x11)
		cert, err := certificate.Issue(kp, sampleAssessment(), "", "exp-demo-0001")
		if err != nil {
			panic(err)
		}
		save(filepath.Join(dir, "genuine.json"), *cert)

		// An attached revocation: signed by the same issuer over the
		// certificate's canonical signed payload. The field is outside the
		// certificate's own signed payload, so the seal still verifies.
		revoked := load(filepath.Join(dir, "genuine.json"))
		payload, err := certificate.SignedPayload(&revoked)
		if err != nil {
			panic(err)
		}
		st, err := revocation.Sign(kp, "certificate", revoked.CertificateID, payload, "key compromise", time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC))
		if err != nil {
			panic(err)
		}
		revoked.Revocation = &revocation.Proof{Statement: st}
		save(filepath.Join(dir, "revoked.json"), revoked)

		// An issuer statement: the signer is active, a second key is
		// superseded and a third is compromised, with a window on the first.
		keyB := fixedKeypair(0x44)
		keyC := fixedKeypair(0x55)
		ist := issuer.Statement{
			Issuer:   "Sift Demo Issuer",
			Sequence: 0,
			Keys: []issuer.Key{
				{Key: hex.EncodeToString(kp.Public), Status: issuer.StatusActive, NotBefore: "2026-01-01T00:00:00Z", NotAfter: "2027-01-01T00:00:00Z"},
				{Key: hex.EncodeToString(keyB.Public), Status: issuer.StatusSuperseded, NotBefore: "2025-01-01T00:00:00Z"},
				{Key: hex.EncodeToString(keyC.Public), Status: issuer.StatusCompromised},
			},
			IssuedAt: "2026-05-01T00:00:00Z",
		}
		ist, err = issuer.Sign(kp, ist)
		if err != nil {
			panic(err)
		}
		raw, err := json.MarshalIndent(ist, "", "  ")
		if err != nil {
			panic(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "issuer.json"), append(raw, '\n'), 0o600); err != nil {
			panic(err)
		}
		fmt.Println("wrote", filepath.Join(dir, "issuer.json"))

		// A three-statement chain: rotate A out, then mark it compromised
		// from B. The broken copy drops the middle statement. It starts from
		// its own statement 0 (both keys active), not the one above, whose B
		// is already superseded.
		st0 := issuer.Statement{
			Issuer: "Sift Demo Issuer", Sequence: 0,
			Keys: []issuer.Key{
				{Key: hex.EncodeToString(kp.Public), Status: issuer.StatusActive, NotBefore: "2026-01-01T00:00:00Z", NotAfter: "2027-01-01T00:00:00Z"},
				{Key: hex.EncodeToString(keyB.Public), Status: issuer.StatusActive},
			},
			IssuedAt: "2026-05-01T00:00:00Z",
		}
		st0, err = issuer.Sign(kp, st0)
		if err != nil {
			panic(err)
		}
		st1 := issuer.Statement{
			Issuer: "Sift Demo Issuer", Sequence: 1, PreviousHash: st0.Digest(),
			Keys: []issuer.Key{
				{Key: hex.EncodeToString(kp.Public), Status: issuer.StatusSuperseded},
				{Key: hex.EncodeToString(keyB.Public), Status: issuer.StatusActive},
			},
			IssuedAt: "2026-06-01T00:00:00Z",
		}
		st1, err = issuer.Sign(kp, st1)
		if err != nil {
			panic(err)
		}
		st2 := issuer.Statement{
			Issuer: "Sift Demo Issuer", Sequence: 2, PreviousHash: st1.Digest(),
			Keys: []issuer.Key{
				{Key: hex.EncodeToString(kp.Public), Status: issuer.StatusCompromised},
				{Key: hex.EncodeToString(keyB.Public), Status: issuer.StatusActive},
			},
			IssuedAt: "2026-07-01T00:00:00Z",
		}
		st2, err = issuer.Sign(keyB, st2)
		if err != nil {
			panic(err)
		}
		writeJSON(filepath.Join(dir, "issuer-chain.json"), []issuer.Statement{st0, st1, st2})
		writeJSON(filepath.Join(dir, "issuer-chain-broken.json"), []issuer.Statement{st0, st2})

		// Reversing the findings changes the file bytes but not the signed
		// payload: the canonical form sorts them.
		reordered := load(filepath.Join(dir, "genuine.json"))
		for i, j := 0, len(reordered.Assessment.Findings)-1; i < j; i, j = i+1, j-1 {
			reordered.Assessment.Findings[i], reordered.Assessment.Findings[j] = reordered.Assessment.Findings[j], reordered.Assessment.Findings[i]
		}
		save(filepath.Join(dir, "reordered.json"), reordered)

		sig := load(filepath.Join(dir, "genuine.json"))
		sig.Signature = flipHex(sig.Signature)
		save(filepath.Join(dir, "tampered-signature.json"), sig)

		risk := load(filepath.Join(dir, "genuine.json"))
		risk.Assessment.RiskScore++
		save(filepath.Join(dir, "tampered-risk.json"), risk)

		env := load(filepath.Join(dir, "genuine.json"))
		env.ValidityPeriod = "91 days"
		save(filepath.Join(dir, "tampered-envelope.json"), env)

		html := load(filepath.Join(dir, "genuine.json"))
		html.HTML += "<!-- appended after signing -->"
		save(filepath.Join(dir, "tampered-html.json"), html)

		seal := load(filepath.Join(dir, "genuine.json"))
		start := strings.Index(seal.HTML, `<div class="seal">`)
		if start < 0 {
			panic("no seal block in the rendered certificate")
		}
		pos := strings.Index(seal.HTML[start:], seal.CertificateID)
		if pos < 0 {
			panic("the seal does not display the certificate id")
		}
		at := start + pos
		seal.HTML = seal.HTML[:at] + "ss-cert-0000000000000000" + seal.HTML[at+len(seal.CertificateID):]
		save(filepath.Join(dir, "tampered-seal.json"), seal)

	case "verify":
		failed := 0
		for _, path := range os.Args[2:] {
			c := load(path)
			err := certificate.Verify(&c)
			verdict := "PASS"
			if err != nil {
				verdict = "FAIL"
				failed++
			}
			fmt.Printf("%s %s\n", filepath.Base(path), verdict)
		}
		if failed > 0 {
			os.Exit(1)
		}

	case "chain":
		raw, err := os.ReadFile(os.Args[2])
		if err != nil {
			panic(err)
		}
		var chain []issuer.Statement
		if err := json.Unmarshal(raw, &chain); err != nil {
			panic(err)
		}
		verdict := "VALID"
		if err := issuer.VerifyChain(chain); err != nil {
			verdict = "INVALID"
			fmt.Fprintln(os.Stderr, "chain:", err)
		}
		fmt.Printf("%s %s\n", filepath.Base(os.Args[2]), verdict)

	case "issuer":
		raw, err := os.ReadFile(os.Args[2])
		if err != nil {
			panic(err)
		}
		st, err := issuer.Parse(raw)
		if err != nil {
			panic(err)
		}
		at, err := time.Parse(time.RFC3339Nano, os.Args[3])
		if err != nil {
			panic(err)
		}
		verdict := "VALID"
		if st.Validate() != nil {
			verdict = "INVALID"
		}
		fmt.Printf("%s %s signer=%t", filepath.Base(os.Args[2]), verdict, st.SignerUsable())
		for _, k := range st.Keys {
			fmt.Printf(" %s=%t", k.Status, st.KeyUsableAt(k.Key, at))
		}
		fmt.Println()

	case "revocation":
		c := load(os.Args[2])
		status := "NONE"
		if c.Revocation != nil {
			st := c.Revocation.Statement
			payload, err := certificate.SignedPayload(&c)
			switch {
			case err != nil,
				st.VerifySignature() != nil,
				st.Matches("certificate", c.CertificateID, payload) != nil,
				!strings.EqualFold(st.IssuerKey, c.PublicKey):
				status = "INVALID"
			default:
				status = "REVOKED"
			}
		}
		fmt.Printf("%s %s\n", filepath.Base(os.Args[2]), status)

	case "payload":
		c := load(os.Args[2])
		msg, err := certificate.SignedPayload(&c)
		if err != nil {
			panic(err)
		}
		fmt.Println(hex.EncodeToString(msg))

	default:
		fmt.Fprintln(os.Stderr, "unknown subcommand", os.Args[1])
		os.Exit(2)
	}
}
