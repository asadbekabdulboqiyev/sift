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
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
	"github.com/asadbekabdulboqiyev/sift/internal/issuer"
	"github.com/asadbekabdulboqiyev/sift/internal/revocation"
	"github.com/asadbekabdulboqiyev/sift/internal/sealqr"
	"github.com/asadbekabdulboqiyev/sift/internal/translog"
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

// writeQR renders a real QR code (the project's own sealqr encoder) as a PNG
// with a four-module quiet zone, so the browser smoke decodes a genuine image
// through jsQR instead of a hand-drawn matrix.
func writeQR(dir, name, text string) {
	m, err := sealqr.Encode(text, sealqr.ECL)
	if err != nil {
		panic(err)
	}
	const scale, quiet = 8, 4
	n := len(m)
	size := (n + 2*quiet) * scale
	img := image.NewGray(image.Rect(0, 0, size, size))
	for i := range img.Pix {
		img.Pix[i] = 255
	}
	for r := 0; r < n; r++ {
		for c := 0; c < n; c++ {
			if !m[r][c] {
				continue
			}
			for dy := 0; dy < scale; dy++ {
				for dx := 0; dx < scale; dx++ {
					img.SetGray((quiet+c)*scale+dx, (quiet+r)*scale+dy, color.Gray{Y: 0})
				}
			}
		}
	}
	writePNG(dir, name, img)
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func writePNG(dir, name string, img image.Image) {
	f, err := os.Create(filepath.Join(dir, name))
	if err != nil {
		panic(err)
	}
	if err := png.Encode(f, img); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
	fmt.Println("wrote", filepath.Join(dir, name))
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
	case "stress":
		writeStressFixtures(os.Args[2])
	case "crl":
		writeCRLFixture(os.Args[2], os.Args[3], os.Args[4])
	case "status":
		printStatusVerdict(os.Args[2], os.Args[3])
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

		// The ss-cert/v4 layout: same signed payload semantics, fixed A4
		// sheets with a paginated annex.
		certV4, err := certificate.IssueV4(kp, sampleAssessment(), "", "exp-demo-0001")
		if err != nil {
			panic(err)
		}
		save(filepath.Join(dir, "v4.json"), *certV4)

		// The ss-cert/v5 payload signs the display fields and the seal
		// template; the layout is v4's.
		certV5, err := certificate.IssueV5(kp, sampleAssessment(), "", "exp-demo-0001")
		if err != nil {
			panic(err)
		}
		save(filepath.Join(dir, "v5.json"), *certV5)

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

		// A real transparency log: two decoys around the issuer and
		// revocation statements, a signed head and a witness cosignature.
		// Bundles are emitted for both statements, plus tampered variants
		// that must each fail for a different reason.
		logDir, err := os.MkdirTemp("", "sift-translog-fixtures-")
		if err != nil {
			panic(err)
		}
		defer func() { _ = os.RemoveAll(logDir) }()
		lg, err := translog.Open(logDir)
		if err != nil {
			panic(err)
		}
		for _, a := range []struct {
			kind, id string
			artifact []byte
		}{
			{"artifact", "decoy-0", []byte("first decoy entry")},
			{"issuer", ist.Issuer, ist.Marshal()},
			{"revocation", revoked.CertificateID, st.Marshal()},
			{"artifact", "decoy-1", []byte("last decoy entry")},
		} {
			if _, _, err := lg.Anchor(a.kind, a.id, a.artifact); err != nil {
				panic(err)
			}
		}
		head := lg.TreeHead()
		wit, err := translog.OpenWitness(logDir)
		if err != nil {
			panic(err)
		}
		cosig, err := wit.Cosign(head, nil)
		if err != nil {
			panic(err)
		}
		ib, err := lg.Bundle(1, &head, &cosig)
		if err != nil {
			panic(err)
		}
		rb, err := lg.Bundle(2, &head, &cosig)
		if err != nil {
			panic(err)
		}
		writeJSON(filepath.Join(dir, "translog-issuer.json"), issuer.Proof{Statement: ist, Bundle: &ib})
		writeJSON(filepath.Join(dir, "translog-revocation.json"), revocation.Proof{Statement: st, Bundle: &rb})

		// Each tampered copy breaks exactly one link of the proof chain.
		tamper := func(name string, edit func(b *translog.Bundle)) {
			b := ib
			b.AuditPath = append([]string(nil), ib.AuditPath...)
			edit(&b)
			writeJSON(filepath.Join(dir, name), issuer.Proof{Statement: ist, Bundle: &b})
		}
		tamper("translog-wrong-leaf.json", func(b *translog.Bundle) { b.Anchor.SHA256 = flipHex(b.Anchor.SHA256) })
		tamper("translog-wrong-root.json", func(b *translog.Bundle) { b.TreeHead.RootHash = flipHex(b.TreeHead.RootHash) })
		tamper("translog-truncated.json", func(b *translog.Bundle) { b.AuditPath = b.AuditPath[:len(b.AuditPath)-1] })
		tamper("translog-bad-head.json", func(b *translog.Bundle) { b.TreeHead.Signature = flipHex(b.TreeHead.Signature) })
		tamper("translog-bad-witness.json", func(b *translog.Bundle) {
			w := *b.Witness
			w.Signature = flipHex(w.Signature)
			b.Witness = &w
		})

		cons, err := lg.ConsistencyProof(2)
		if err != nil {
			panic(err)
		}
		writeJSON(filepath.Join(dir, "translog-consistency.json"), cons)

		// A second log for negative anchor-identity tests: the inclusion
		// proof is valid, but the anchor names the wrong kind or record.
		negDir, err := os.MkdirTemp("", "sift-translog-neg-")
		if err != nil {
			panic(err)
		}
		defer func() { _ = os.RemoveAll(negDir) }()
		nlg, err := translog.Open(negDir)
		if err != nil {
			panic(err)
		}
		if _, _, err := nlg.Anchor("artifact", ist.Issuer, ist.Marshal()); err != nil {
			panic(err)
		}
		nhead := nlg.TreeHead()
		nib, err := nlg.Bundle(0, &nhead, nil)
		if err != nil {
			panic(err)
		}
		writeJSON(filepath.Join(dir, "translog-issuer-wrong-kind.json"), issuer.Proof{Statement: ist, Bundle: &nib})
		if _, _, err := nlg.Anchor("revocation", "some-other-id", st.Marshal()); err != nil {
			panic(err)
		}
		nhead2 := nlg.TreeHead()
		nrb, err := nlg.Bundle(1, &nhead2, nil)
		if err != nil {
			panic(err)
		}
		writeJSON(filepath.Join(dir, "translog-revocation-wrong-id.json"), revocation.Proof{Statement: st, Bundle: &nrb})
		// A genuine issuer proof from the OTHER log: its identity key differs
		// from the first log's, so a pinned key must refuse it.
		if _, _, err := nlg.Anchor("issuer", ist.Issuer, ist.Marshal()); err != nil {
			panic(err)
		}
		nhead3 := nlg.TreeHead()
		nib3, err := nlg.Bundle(2, &nhead3, nil)
		if err != nil {
			panic(err)
		}
		writeJSON(filepath.Join(dir, "translog-issuer-other-log.json"), issuer.Proof{Statement: ist, Bundle: &nib3})
		badCons := cons
		badCons.Proof = append([]string(nil), cons.Proof...)
		badCons.Proof[len(badCons.Proof)-1] = flipHex(badCons.Proof[len(badCons.Proof)-1])
		writeJSON(filepath.Join(dir, "translog-consistency-bad.json"), badCons)

		// A chain whose keys are in no shipped trust store, so the UI can
		// exercise unpinned -> pinned without touching the demo issuer.
		keyD := fixedKeypair(0x66)
		keyE := fixedKeypair(0x77)
		f0 := issuer.Statement{
			Issuer: "Sift Fresh Issuer", Sequence: 0,
			Keys:     []issuer.Key{{Key: hex.EncodeToString(keyD.Public), Status: issuer.StatusActive, NotBefore: "2026-01-01T00:00:00Z", NotAfter: "2027-01-01T00:00:00Z"}},
			IssuedAt: "2026-05-01T00:00:00Z",
		}
		f0, err = issuer.Sign(keyD, f0)
		if err != nil {
			panic(err)
		}
		f1 := issuer.Statement{
			Issuer: "Sift Fresh Issuer", Sequence: 1, PreviousHash: f0.Digest(),
			Keys: []issuer.Key{
				{Key: hex.EncodeToString(keyD.Public), Status: issuer.StatusSuperseded},
				{Key: hex.EncodeToString(keyE.Public), Status: issuer.StatusActive},
			},
			IssuedAt: "2026-06-01T00:00:00Z",
		}
		f1, err = issuer.Sign(keyD, f1)
		if err != nil {
			panic(err)
		}
		writeJSON(filepath.Join(dir, "issuer-chain-fresh.json"), []issuer.Statement{f0, f1})

		// Real QR images for the browser smoke: a short VPMP payload routed
		// into the verifier, a detached URL (too long to carry a full
		// signature in a version-10 code), unparseable text, and a PNG that
		// contains no QR code at all.
		vpmpPayload := "#vpmp=" + base64.RawURLEncoding.EncodeToString([]byte(`{"bundle":{"format":"vpmp/v1"}}`))
		writeQR(dir, "qr-vpmp.png", vpmpPayload)
		qrDigest := strings.Repeat("ab", 32)
		qrSig := hex.EncodeToString(ed25519.Sign(kp.Private, mustHex(qrDigest)))
		writeQR(dir, "qr-detached.png", "#det="+qrDigest+qrSig+hex.EncodeToString(kp.Public))
		writeQR(dir, "qr-detached-bad.png", "#det="+qrDigest+flipHex(qrSig)+hex.EncodeToString(kp.Public))
		writeQR(dir, "qr-garbage.png", "hello world")
		writePNG(dir, "qr-blank.png", image.NewGray(image.Rect(0, 0, 132, 132)))

		// Multi-part QR: issuer-chain.json split across version-10 codes,
		// each carrying one base64url slice and a shared group id.
		chainBytes, err := os.ReadFile(filepath.Join(dir, "issuer-chain.json"))
		if err != nil {
			panic(err)
		}
		const chunkSize = 160
		sum := sha256.Sum256(chainBytes)
		group := hex.EncodeToString(sum[:])[:8]
		total := (len(chainBytes) + chunkSize - 1) / chunkSize
		for i := 0; i < total; i++ {
			end := i*chunkSize + chunkSize
			if end > len(chainBytes) {
				end = len(chainBytes)
			}
			chunk := base64.RawURLEncoding.EncodeToString(chainBytes[i*chunkSize : end])
			writeQR(dir, fmt.Sprintf("qr-chain-%02d.png", i), fmt.Sprintf("#vpmp-part=%s.%d.%d.%s", group, i, total, chunk))
		}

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

	case "trust":
		raw, err := os.ReadFile(os.Args[2])
		if err != nil {
			panic(err)
		}
		var chain []issuer.Statement
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) > 0 && trimmed[0] == '{' {
			var one issuer.Statement
			if err := json.Unmarshal(raw, &one); err != nil {
				panic(err)
			}
			chain = []issuer.Statement{one}
		} else if err := json.Unmarshal(raw, &chain); err != nil {
			panic(err)
		}
		if len(chain) == 0 {
			panic("empty chain")
		}
		resolve := func(arg, kind string) string {
			switch arg {
			case "-":
				return ""
			case "auto":
				if kind == "digest" {
					return chain[0].Digest()
				}
				return chain[0].Keys[0].Key
			case "compromised":
				for _, k := range chain[0].Keys {
					if k.Status == issuer.StatusCompromised {
						return k.Key
					}
				}
				return "ffff" + strings.Repeat("0", 60)
			}
			return arg
		}
		digest := resolve(os.Args[3], "digest")
		key := resolve(os.Args[4], "key")
		store := attest.NewTrustStore()
		line := fmt.Sprintf("trusted=%t", issuer.Trusted(chain, digest, key))
		if res, err := issuer.PinTrust(store, chain); err != nil {
			line += " pin=REFUSED"
		} else {
			line += fmt.Sprintf(" pin=ok added=%d removed=%d seq=%d", res.Added, res.Removed, res.Sequence)
		}
		// A rollback to a prefix must be refused, and re-pinning the same
		// chain must succeed without adding duplicates.
		if _, err := issuer.PinTrust(store, chain[:len(chain)-1]); err != nil {
			line += " rollback=refused"
		} else {
			line += " rollback=accepted"
		}
		if _, err := issuer.PinTrust(store, chain); err != nil {
			line += " repin=REFUSED"
		} else {
			line += " repin=ok"
		}
		if len(os.Args) > 5 {
			at, err := time.Parse(time.RFC3339Nano, os.Args[5])
			if err != nil {
				panic(err)
			}
			// The head store retires every old key; a store pinned at the
			// previous statement keeps the superseded window to probe.
			prefixStore := attest.NewTrustStore()
			if _, err := issuer.PinTrust(prefixStore, chain[:len(chain)-1]); err != nil {
				line += " prefix=REFUSED"
			} else {
				line += " prefix=ok"
			}
			for _, pair := range []struct {
				name  string
				store *attest.TrustStore
			}{{"lookup", store}, {"prefixlookup", prefixStore}} {
				fmt.Print(line, " ", pair.name)
				line = ""
				for _, e := range pair.store.Entries() {
					_, ok := pair.store.LookupAt(e.Key, at)
					fmt.Printf(" %s:%s=%t", e.Key[:8], e.Status, ok)
				}
			}
			fmt.Println()
			return
		}
		fmt.Println(line)

	case "translog":
		raw, err := os.ReadFile(os.Args[2])
		if err != nil {
			panic(err)
		}
		var proof struct {
			Statement json.RawMessage  `json:"statement"`
			Bundle    *translog.Bundle `json:"bundle"`
		}
		if err := json.Unmarshal(raw, &proof); err != nil {
			panic(err)
		}
		ok := false
		if proof.Bundle != nil {
			switch proof.Bundle.Anchor.Kind {
			case "issuer":
				stmt, err := issuer.Parse(proof.Statement)
				if err == nil {
					ok = issuer.Proof{Statement: stmt, Bundle: proof.Bundle}.Verify(nil, nil) == nil
				}
			case "revocation":
				var st revocation.Statement
				if err := json.Unmarshal(proof.Statement, &st); err == nil {
					err := translog.VerifyBundle(*proof.Bundle, st.Marshal(), nil, nil, false)
					ok = err == nil && proof.Bundle.Anchor.ID == st.ArtifactID
				}
			}
		}
		fmt.Printf("logged=%t", ok)
		if ok {
			fmt.Printf(" leaf=%d size=%d root=%s path=%d witness=%t", proof.Bundle.LeafIndex, proof.Bundle.TreeHead.TreeSize, proof.Bundle.TreeHead.RootHash, len(proof.Bundle.AuditPath), proof.Bundle.Witness != nil)
		}
		fmt.Println()

	case "consistency":
		raw, err := os.ReadFile(os.Args[2])
		if err != nil {
			panic(err)
		}
		var c translog.Consistency
		if err := json.Unmarshal(raw, &c); err != nil {
			panic(err)
		}
		first, err := hex.DecodeString(c.FirstRoot)
		if err != nil {
			panic(err)
		}
		second, err := hex.DecodeString(c.SecondRoot)
		if err != nil {
			panic(err)
		}
		var f, s translog.Hash
		copy(f[:], first)
		copy(s[:], second)
		var proofHashes []translog.Hash
		for _, h := range c.Proof {
			b, err := hex.DecodeString(h)
			if err != nil {
				panic(err)
			}
			var x translog.Hash
			copy(x[:], b)
			proofHashes = append(proofHashes, x)
		}
		fmt.Printf("consistency=%t\n", translog.VerifyConsistency(c.FirstSize, c.SecondSize, f, s, proofHashes))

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

// --- stress fixtures -------------------------------------------------------
//
// stress produces certificates at institutional scale: 150+ findings, long
// Unicode/URL strings, expired and future validity windows, and a two-step key
// rotation chain. scripts/verify-cert-parity.sh feeds them to both the Go and
// the JavaScript verifier and requires identical verdicts.

func stressFindings(n int) []certificate.Finding {
	title := "Ҳисоб-китобдаги заифлик: 日本語のテスト 💳 Ünïcödé — O'zbekiston bank API"
	out := make([]certificate.Finding, 0, n)
	for i := 0; i < n; i++ {
		sev := []string{"critical", "high", "medium", "low", "info"}[i%5]
		out = append(out, certificate.Finding{
			ID:          fmt.Sprintf("STRESS-%03d", i),
			Severity:    sev,
			Title:       fmt.Sprintf("[%s] %s #%d", strings.ToUpper(sev), title, i),
			Evidence:    fmt.Sprintf("response contained %d bytes; header value %q", 1024+i, strings.Repeat("ev-", 30)),
			URL:         fmt.Sprintf("https://bank.example/api/v1/accounts/%d/statements?from=2026-01-01&to=2026-12-31&currency=UZS&trace=%s", i, strings.Repeat("ab", 40)),
			Category:    "stress",
			Impact:      "long impact statement that must wrap: " + strings.Repeat("impact ", 10),
			CWE:         fmt.Sprintf("CWE-%d", 20+i%80),
			Confidence:  []string{"verified", "heuristic", "unchecked"}[i%3],
			Remediation: "apply the documented fix: " + strings.Repeat("remediate ", 8),
			References:  []string{"https://owasp.org/www-project-top-ten/", "https://cwe.mitre.org/data/definitions/89.html"},
		})
	}
	return out
}

func stressAssessment(n int, started, ended string) certificate.Assessment {
	f := stressFindings(n)
	counts := certificate.Counts{}
	for _, x := range f {
		switch x.Severity {
		case "critical":
			counts.Critical++
		case "high":
			counts.High++
		case "medium":
			counts.Medium++
		case "low":
			counts.Low++
		case "info":
			counts.Info++
		}
	}
	st, _ := time.Parse(time.RFC3339, started)
	en, _ := time.Parse(time.RFC3339, ended)
	return certificate.Assessment{
		Target: "https://bank.example/" + strings.Repeat("segment/", 10), Scope: "all authenticated banking APIs",
		Started: started, Ended: ended, Duration: en.Sub(st).String(),
		RiskScore: 91, Grade: "F", Verdict: "CRITICAL RISK -- immediate remediation required",
		Counts: counts, Findings: f, SignedAt: ended, Issuer: "Sift Security Lab -- Asadbek Abdulboqiyev",
		Covered: []string{"tech", "ports", "subdomains", "crawl", "headers", "tls", "waf", "load_test", "vulns", "owasp", "compliance"},
	}
}

func stressInstitutional(notBefore, notAfter, keyID string) certificate.Institutional {
	return certificate.Institutional{
		SerialNumber: "22927e63-cfae-5bc5-816f-a33cb5e142cc",
		IssuerDN:     certificate.IssuerDN{CN: "Sift Security Lab", O: "Sift Evidence Protocol", OU: "Assurance", C: "UZ"},
		SubjectURI:   "https://bank.example/" + strings.Repeat("segment/", 10),
		ResolvedIP:   "203.0.113.7", TLSFingerprint: strings.Repeat("cd", 32),
		NotBefore: notBefore, NotAfter: notAfter, Mode: certificate.ModeLoadPentest,
		AssuranceGrade: "F",
		ComplianceMatrix: []certificate.ControlStatus{
			{Framework: "ISO/IEC 27001:2022", ID: "A.8.25", Title: "Secure development life cycle", Status: "PASS"},
			{Framework: "PCI-DSS v4.0", ID: "6.2.4", Title: "Software engineering techniques", Status: "FAIL"},
			{Framework: "OWASP ASVS 4.0", ID: "V1.2.3", Title: "Input validation", Status: "NOT_TESTED"},
			{Framework: "SOC 2 Type II", ID: "CC7.1", Title: "Configuration change detection", Status: "PASS"},
			 {Framework: "PCI-DSS v4.0", ID: "3.4.1", Title: "Cardholder data protection", Status: "FAIL"},
		},
		QuorumSignoffs: []certificate.OfficerSignoff{
			{Officer: "alice", KeyID: keyID, SignedAt: notBefore},
			{Officer: "bob", KeyID: strings.Repeat("bd", 32), SignedAt: notBefore},
		},
	}
}

// writeStressFixtures writes stress-001..003.json: an expired-window report
// with 160 findings, a future-window report with 155 findings, and the same
// chain continued under a rotated key.
func writeStressFixtures(dir string) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		panic(err)
	}
	kp1 := fixedKeypair(0x21)
	kp2 := fixedKeypair(0x22)

	c1, err := certificate.IssueV6(kp1,
		stressAssessment(160, "2026-12-19T15:00:00Z", "2026-12-19T16:02:03.5Z"),
		"", "stress-1", stressInstitutional("2024-01-01T00:00:00Z", "2024-06-01T00:00:00Z", strings.Repeat("ab", 32)))
	if err != nil {
		panic(err)
	}
	save(filepath.Join(dir, "stress-001.json"), *c1)

	h1, err := certificate.CertificateHash(c1)
	if err != nil {
		panic(err)
	}
	c2, err := certificate.IssueV6(kp2,
		stressAssessment(155, "2026-12-20T15:00:00Z", "2026-12-20T16:02:03.5Z"),
		h1, "stress-2", stressInstitutional("2030-01-01T00:00:00Z", "2030-06-01T00:00:00Z", strings.Repeat("ce", 32)))
	if err != nil {
		panic(err)
	}
	save(filepath.Join(dir, "stress-002.json"), *c2)

	h2, err := certificate.CertificateHash(c2)
	if err != nil {
		panic(err)
	}
	c3, err := certificate.IssueV6(kp1,
		stressAssessment(150, "2026-12-21T15:00:00Z", "2026-12-21T16:02:03.5Z"),
		h2, "stress-3", stressInstitutional("2026-01-01T00:00:00Z", "2027-06-01T00:00:00Z", strings.Repeat("ab", 32)))
	if err != nil {
		panic(err)
	}
	save(filepath.Join(dir, "stress-003.json"), *c3)

	// stress-004 is correctly signed but carries a Merkle root that does not
	// reproduce its evidence: both verifiers must reject it.
	c4, err := certificate.IssueV6(kp1,
		stressAssessment(150, "2026-12-22T15:00:00Z", "2026-12-22T16:02:03.5Z"),
		"", "stress-4", func() certificate.Institutional {
			inst := stressInstitutional("2026-01-01T00:00:00Z", "2027-06-01T00:00:00Z", strings.Repeat("ab", 32))
			inst.MerkleRoot = strings.Repeat("ef", 32)
			return inst
		}())
	if err != nil {
		panic(err)
	}
	save(filepath.Join(dir, "stress-004.json"), *c4)

	// stress-005 carries a second officer's co-signature; stress-006 is the
	// same document with one nibble of that co-signature flipped, so both
	// verifiers must reject it.
	c5, err := certificate.IssueV6(kp1,
		stressAssessment(150, "2026-12-23T15:00:00Z", "2026-12-23T16:02:03.5Z"),
		"", "stress-5", stressInstitutional("2026-01-01T00:00:00Z", "2027-06-01T00:00:00Z", strings.Repeat("ab", 32)))
	if err != nil {
		panic(err)
	}
	if err := certificate.Cosign(kp2, c5, "Officer Bob", "2026-12-23T17:00:00Z"); err != nil {
		panic(err)
	}
	save(filepath.Join(dir, "stress-005-cosigned.json"), *c5)

	tampered := *c5
	tampered.Cosignatures = append([]certificate.Cosignature(nil), c5.Cosignatures...)
	sig := []byte(tampered.Cosignatures[0].Signature)
	if sig[0] == '0' {
		sig[0] = '1'
	} else {
		sig[0] = '0'
	}
	tampered.Cosignatures[0].Signature = string(sig)
	save(filepath.Join(dir, "stress-006-cosigned-tampered.json"), tampered)

	fmt.Println("wrote stress fixtures to", dir)
}

// writeCRLFixture signs a status list for cert with the stress issuer key.
// mode is "revoked" (the certificate id is listed) or "active" (it is not).
func writeCRLFixture(certPath, outPath, mode string) {
	c := load(certPath)
	ids := []string{"ss-cert-not-this-one"}
	if mode == "revoked" {
		ids = []string{c.CertificateID}
	}
	list, err := revocation.SignStatusList(fixedKeypair(0x21), ids, time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC))
	if err != nil {
		panic(err)
	}
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(outPath, append(raw, '\n'), 0o600); err != nil {
		panic(err)
	}
	fmt.Println("wrote", outPath)
}

// printStatusVerdict prints "<cert> REVOKED|ACTIVE|ERROR ..." exactly like the
// JavaScript CLI's --status-list mode.
func printStatusVerdict(certPath, listPath string) {
	c := load(certPath)
	name := filepath.Base(certPath)
	raw, err := os.ReadFile(filepath.Clean(listPath))
	if err != nil {
		fmt.Printf("%s ERROR %v\n", name, err)
		return
	}
	list, err := revocation.ParseStatusList(raw)
	if err != nil {
		fmt.Printf("%s ERROR %v\n", name, err)
		return
	}
	if err := list.VerifySignature(); err != nil {
		fmt.Printf("%s ERROR %v\n", name, err)
		return
	}
	if !strings.EqualFold(list.IssuerKey, c.PublicKey) {
		fmt.Printf("%s ERROR the list is signed by a different key, not this certificate issuer\n", name)
		return
	}
	verdict := "ACTIVE"
	if list.IsRevoked(c.CertificateID) {
		verdict = "REVOKED"
	}
	fmt.Printf("%s %s %s\n", name, verdict, list.IssuedAt)
}
