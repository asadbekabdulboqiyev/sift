package main

// cmdCertificate implements `Sift certificate` — issue and verify
// Ed25519-signed security assessment certificates (ss-cert/v1, v2 and v3, pure English).
//
// The command is zero-flag by design: point it at a file and it works out what
// the file is.
//
//	Sift certificate                        # short guide
//	Sift certificate pentest.json           # issue cert.json/.html/.pdf
//	Sift certificate cert.json              # verify it
//	Sift certificate cert.pdf               # verify a printed copy
//	Sift certificate cert.pdf --allow-unpinned  # relax the anchor requirement
//	Sift certificate --explain              # plain-English explanation
//
// The old flag forms still work (`--from`, `--verify --cert`); nothing that
// scripts already use was removed. F-02 (2026-11-20): --require-anchor is ON by
// default, so an unpinned signer is INVALID unless --allow-unpinned is passed.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
	"github.com/asadbekabdulboqiyev/sift/internal/report"
	"github.com/asadbekabdulboqiyev/sift/internal/transparency"
)

// defaultCertificateKeyPath is the persistent sealing identity. It lives with
// the rest of the local state so every certificate this machine issues carries
// the same signer and re-sealing does not require hunting for a key file.
func defaultCertificateKeyPath() string {
	return filepath.Join(authz.ConfigHome(), "certificate-key.pem")
}

func cmdCertificate() {
	if len(os.Args) > 2 && os.Args[2] == "revoke" {
		cmdCertificateRevoke()
		return
	}
	if len(os.Args) > 2 && os.Args[2] == "export" {
		cmdCertificateExport()
		return
	}
	if len(os.Args) > 2 && os.Args[2] == "cosign" {
		cmdCertificateCosign()
		return
	}
	if len(os.Args) > 2 && os.Args[2] == "redact" {
		cmdCertificateRedact()
		return
	}
	var (
		from           string
		out            string
		format         string
		keyPath        string
		issuer         string
		verify         bool
		certPath       string
		explain        bool
		quiet          bool
		trustPath      string
		require        bool
		allowUnpinned  bool
		asJSON         bool
		trEnabled      bool
		trRequire      bool
		trWitness      bool
		bundlePath     string
		bundleOut      string
		logKeyFile     string
		witnessKeyFile string
		revocationPath string
		statusListPath string
		issuerPath     string
		issuerKeyPath  string
		requireValid   bool
		signerRef      string
		evidenceIndex  string
	)

	fs := flag.NewFlagSet("certificate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	fs.StringVar(&from, "from", "", "pentest JSON report to certify (optional: a positional file is auto-detected)")
	fs.StringVar(&out, "out", "cert", "output certificate stem (json/html/pdf derived from it)")
	fs.StringVar(&format, "format", "all", "output format: json, html, pdf, all")
	fs.StringVar(&keyPath, "key", "", "Ed25519 keypair PEM that seals the certificate (default: persistent key in the Sift home)")
	fs.StringVar(&signerRef, "signer", "", "resolve signing through an external signer: file://, vault://, awskms:// or pkcs11:// (env SIFT_SIGNER); remote signers require --v5")
	fs.StringVar(&issuer, "issuer", "Sift assessment", "certificate issuer name")
	fs.BoolVar(&verify, "verify", false, "force verify mode")
	fs.StringVar(&certPath, "cert", "", "certificate file to verify")
	fs.BoolVar(&explain, "explain", false, "explain what the certificate is and how to get/check one")
	fs.BoolVar(&quiet, "quiet", false, "only print the result, not the next steps")
	var v4Layout bool
	fs.BoolVar(&v4Layout, "v4", false, "issue with the ss-cert/v4 layout (fixed A4 sheets, paginated annex); the signed payload semantics are v3's")
	var v5Layout bool
	fs.BoolVar(&v5Layout, "v5", false, "issue as ss-cert/v5 (signs verify_url, organization and the seal template; same layout as v4)")
	var v6Layout bool
	fs.BoolVar(&v6Layout, "v6", false, "issue as ss-cert/v6 (institutional payload: X.500 identity, serial, validity window, mode, assurance grade, compliance matrix, quorum sign-offs, Merkle root)")
	fs.StringVar(&trustPath, "trust-store", "", "issuer trust store (JSON file or key directory); default: $SIFT_HOME/trust.json when it exists")
	// F-02: secure default at the CLI layer; the certificate library keeps its
	// explicit requireAnchor parameter unchanged for other callers.
	fs.BoolVar(&require, "require-anchor", true, "require a trust anchor (default); fail unless the signer is in the trust store")
	fs.BoolVar(&allowUnpinned, "allow-unpinned", false, "explicitly allow an unpinned signer (disables --require-anchor)")
	fs.BoolVar(&asJSON, "json", false, "emit a machine-readable verification report")
	fs.BoolVar(&trEnabled, "transparency", false, "anchor the certificate in the transparency log when issuing, and check it when verifying")
	fs.BoolVar(&trRequire, "require-transparency", false, "verification fails unless the certificate is anchored and its inclusion proof verifies")
	fs.BoolVar(&trWitness, "witness", false, "cosign the transparency tree head with the local witness after anchoring")
	fs.StringVar(&bundlePath, "bundle", "", "offline transparency proof bundle to check the certificate against (verify)")
	fs.StringVar(&bundleOut, "bundle-out", "", "write an offline transparency proof bundle for this certificate")
	fs.StringVar(&logKeyFile, "log-key", "", "pin the transparency log public key (hex or PEM) when checking an embedded/bundle proof")
	fs.StringVar(&witnessKeyFile, "witness-key", "", "pin the witness public key (hex or PEM) when checking an embedded/bundle proof")
	fs.StringVar(&revocationPath, "revocation", "", "external revocation proof to check against this certificate")
	fs.StringVar(&statusListPath, "status-list", "", "issuer-signed status list (JSON) to check this certificate's id against, offline")
	fs.StringVar(&statusListPath, "crl", "", "alias for --status-list: the issuer-signed revocation list")
	fs.StringVar(&issuerPath, "issuer-statement", "", "issuer statement (or chain) that must list this certificate's signing key as active")
	fs.StringVar(&issuerKeyPath, "issuer-key", "", "pin the issuer key (hex or PEM) the statement chain must start with")
	fs.BoolVar(&requireValid, "require-valid", false, "fail unless the certificate is inside its signed validity period (opt-in: certificates stay verifiable as evidence)")
	fs.StringVar(&evidenceIndex, "evidence-index", "", "when issuing an ss-cert/v6 certificate, also write a machine-readable evidence index (control -> status, evidence, proving tests) to this path")

	if err := fs.Parse(os.Args[2:]); err != nil {
		if err == flag.ErrHelp {
			printCertificateGuide(false)
			return
		}
		fatal(fmt.Errorf("certificate: %w", err))
	}

	positional := fs.Arg(0)

	// Go's flag package stops at the first non-flag argument, so the natural
	// `Sift certificate cert.json --require-anchor` would leave the trailing
	// flags unparsed. Re-parse them so flags work on either side of the file
	// name; the positional captured above is already safe.
	if trailing := fs.Args(); len(trailing) > 1 && strings.HasPrefix(trailing[1], "-") {
		if err := fs.Parse(trailing[1:]); err != nil {
			if err == flag.ErrHelp {
				printCertificateGuide(false)
				return
			}
			fatal(fmt.Errorf("certificate: %w", err))
		}
	}

	// Resolve the trust policy once, after both parses, so a flag placed after
	// the file name cannot slip past the conflict check.
	requireSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "require-anchor" {
			requireSet = true
		}
	})
	anchorRequired, err := resolveAnchorPolicy(require, allowUnpinned, requireSet)
	if err != nil {
		fatal(fmt.Errorf("certificate: %w", err))
	}

	// Transparency policy: environment first, explicit flags override. The
	// same Config drives issuance (anchor) and verification (check).
	tr := transparency.FromEnv()
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "transparency":
			tr.Enabled = trEnabled
		case "require-transparency":
			tr.Require = trRequire
		case "witness":
			tr.Witness = trWitness
		}
	})
	if tr.Require {
		tr.Enabled = true
	}

	// A verify run that names an output asks for a fresh printable copy. This is
	// how an old PDF — printed before PDFs carried their seal — is replaced from
	// the certificate that still verifies.
	formatSet, outSet := false, false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "format":
			formatSet = true
		case "out":
			outSet = true
		}
	})
	// --out is never a silent no-op: whatever format was asked for (pdf is the
	// historical default when --format is omitted), the verified certificate is
	// written there. A printed PDF input is copied byte for byte.
	reissue := ""
	reissueFormat := strings.ToLower(format)
	if !asJSON && outSet {
		reissue = out
		if !formatSet {
			reissueFormat = "pdf"
		}
	}

	if explain || (positional == "" && from == "" && certPath == "" && !verify && !hasCertFlags(fs)) {
		printCertificateGuide(explain)
		return
	}

	// Normalise the three ways to name a file into one path + intent.
	if certPath == "" && verify {
		certPath = positional
	}
	if from == "" && !verify && certPath == "" {
		from = positional
	}

	// A bare file argument decides issue vs verify by its contents.
	if from != "" && certPath == "" {
		kind, err := detectCertificateInput(from)
		if err != nil {
			fatal(err)
		}
		if kind == inputCertificate || kind == inputCertificatePDF {
			certPath = from
			from = ""
		}
	}

	if certPath != "" {
		verifyCertificateFile(certPath, quiet, trustPath, anchorRequired, asJSON, reissue, reissueFormat, tr, bundlePath, logKeyFile, witnessKeyFile, revocationPath, statusListPath, issuerPath, issuerKeyPath, requireValid)
		return
	}

	if from == "" {
		fatal(fmt.Errorf("no input file. Try:\n  Sift certificate pentest.json    # issue\n  Sift certificate cert.json       # verify\n  Sift certificate --explain      # what is this?"))
	}

	if (v4Layout && v5Layout) || (v6Layout && (v4Layout || v5Layout)) {
		fatal(fmt.Errorf("--v4, --v5 and --v6 are mutually exclusive"))
	}
	if evidenceIndex != "" && (v4Layout || v5Layout) {
		fatal(fmt.Errorf("--evidence-index requires the ss-cert/v6 layout (the default, or --v6)"))
	}
	issueCertificate(from, out, format, keyPath, signerRef, issuer, quiet, tr, bundleOut, evidenceIndex, v4Layout, v5Layout, v6Layout)
}

// hasCertFlags reports whether the operator passed any flag at all, so a bare
// `certificate --format html` still reaches the "no input" error instead of the
// guide.
func hasCertFlags(fs *flag.FlagSet) bool {
	found := false
	fs.Visit(func(*flag.Flag) { found = true })
	return found
}

type certificateInput int

const (
	inputUnknown certificateInput = iota
	inputCertificate
	inputCertificatePDF
	inputPentestReport
	inputTemplatesReport
)

// detectCertificateInput sniffs a JSON file. A certificate carries "assessment"
// and "signature"; a pentest report carries "target" and a risk/grade summary.
func detectCertificateInput(path string) (certificateInput, error) {
	raw, err := os.ReadFile(filepath.Clean(path)) // #nosec G304 -- path is an operator-selected input file
	if err != nil {
		if os.IsNotExist(err) {
			return inputUnknown, fmt.Errorf("file not found: %s", path)
		}
		return inputUnknown, fmt.Errorf("read %s: %w", path, err)
	}
	// A printed certificate is a PDF. It is detected before the JSON probe so
	// `Sift certificate cert.pdf` lands in verify mode, not in "not JSON".
	if bytes.HasPrefix(raw, []byte("%PDF-")) {
		return inputCertificatePDF, nil
	}
	// The X.509 and W3C VC exports are certificate copies: verify them too.
	if isX509Export(raw) || isW3CVCExport(raw) {
		return inputCertificate, nil
	}
	// A rendered certificate page embeds its signed JSON; it verifies like any
	// other certificate copy.
	if trimmed := bytes.TrimSpace(raw); len(trimmed) > 0 && trimmed[0] == '<' {
		if len(certificate.ExtractEmbeddedJSON(raw)) > 0 {
			return inputCertificate, nil
		}
		return inputUnknown, fmt.Errorf("%s is HTML but carries no embedded signed certificate", path)
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return inputUnknown, fmt.Errorf("%s is not JSON — expected a pentest report or a certificate: %w", path, err)
	}
	if _, ok := probe["assessment"]; ok {
		if _, ok := probe["signature"]; ok {
			return inputCertificate, nil
		}
	}
	// An ss-cert/v7 selective-disclosure proof is a certificate-family
	// document: it verifies offline like one, from its own embedded key.
	if format, ok := probe["format"]; ok && strings.Contains(string(format), attest.RedactedFormat) {
		return inputCertificate, nil
	}
	// A templates result also carries "target", so it is recognized first.
	if certificate.IsTemplatesReport(raw) {
		return inputTemplatesReport, nil
	}
	if _, ok := probe["target"]; ok {
		return inputPentestReport, nil
	}
	// A load-run attestation bundle carries "format": "vpmp/v1". It is not a
	// certificate, so point the operator at the verifier that understands it
	// instead of reporting a flat "not JSON we know".
	if format, ok := probe["format"]; ok && strings.Contains(string(format), attest.FormatID) {
		return inputUnknown, fmt.Errorf("%s is an attestation bundle (format %q), not a certificate.\nVerify it with:\n  Sift verify --bundle %s", path, attest.FormatID, path)
	}
	return inputUnknown, fmt.Errorf("%s is JSON but not a file we can use — expected a pentest report (needs \"target\"), a certificate (needs \"assessment\"+\"signature\"), or an attestation bundle (needs \"format\":%q)", path, attest.FormatID)
}

func issueCertificate(from, out, format, keyPath, signerRef, issuer string, quiet bool, tr transparency.Config, bundleOut, evidenceIndex string, v4Layout, v5Layout, v6Layout bool) {
	raw, err := os.ReadFile(filepath.Clean(from)) // #nosec G304 -- path is an operator-selected pentest report file
	if err != nil {
		fatal(fmt.Errorf("read report: %w", err))
	}
	kind, kerr := detectCertificateInput(from)
	if kerr != nil {
		fatal(kerr)
	}
	var a certificate.Assessment
	if kind == inputTemplatesReport {
		tr, terr := certificate.ParseTemplatesReport(raw)
		if terr != nil {
			fatal(terr)
		}
		counts := tr.Counts()
		risk := report.ScoreForFindings(counts.Critical, counts.High, counts.Medium, counts.Low)
		a = certificate.BuildTemplatesAssessment(tr, issuer, binaryVersion(), risk,
			report.GradeForScore(risk), report.VerdictFor(counts.Critical, counts.High, counts.Medium, counts.Low))
	} else {
		pr, perr := certificate.ParsePentestReport(raw)
		if perr != nil {
			fatal(perr)
		}
		a = certificate.BuildAssessment(pr, issuer, binaryVersion())
	}

	// Signing identity: an explicit --signer (or SIFT_SIGNER) wins over the
	// local key file. A local file:// signer keeps the classic keypair path;
	// any other backend signs remotely and needs the v5 format, the only one
	// that signs through the Signer abstraction.
	ref := strings.TrimSpace(signerRef)
	if ref == "" {
		ref = strings.TrimSpace(os.Getenv("SIFT_SIGNER"))
	}
	if ref != "" && keyPath != "" {
		fatal(fmt.Errorf("certificate: use either --key or --signer, not both"))
	}
	var (
		cert         *certificate.Certificate
		remoteSigner attest.Signer
		kp           *attest.Keypair
	)
	if ref != "" {
		s, err := attest.ResolveSigner(context.Background(), ref)
		if err != nil {
			fatal(fmt.Errorf("resolve signer: %w", err))
		}
		if lp, ok := s.(*attest.LocalPEMSigner); ok {
			kp, err = lp.Keypair()
			if err != nil {
				fatal(fmt.Errorf("load sealing key: %w", err))
			}
		} else {
			remoteSigner = s
		}
	} else {
		if keyPath == "" {
			keyPath = defaultCertificateKeyPath()
		}
		var created bool
		var err error
		kp, created, err = attest.LoadOrCreateKeypairPEM(keyPath)
		if err != nil {
			fatal(fmt.Errorf("load sealing key: %w", err))
		}
		if created && !quiet {
			fmt.Fprintf(os.Stderr, "sealing key created: %s (mode 0600)\n", keyPath)
		}
	}

	if remoteSigner != nil {
		if !v5Layout {
			fatal(fmt.Errorf("certificate: a remote signer requires --v5 (ss-cert/v5 is the format that signs through a Signer)"))
		}
		cert, err = certificate.IssueV5WithSigner(context.Background(), remoteSigner, a, "", "", "", "")
		if err != nil {
			fatal(fmt.Errorf("sign certificate: %w", err))
		}
	} else {
		switch {
		case v5Layout:
			cert, err = certificate.IssueV5(kp, a, "", "")
		case v4Layout:
			cert, err = certificate.IssueV4(kp, a, "", "")
		default:
			// ss-cert/v6 is the default: institutional metadata is
			// populated automatically when the operator asks for nothing.
			cert, err = certificate.IssueV6(kp, a, "", "", certificate.DefaultInstitutional(a, issuer))
		}
		if err != nil {
			fatal(fmt.Errorf("sign certificate: %w", err))
		}
	}

	// Lifecycle: a certificate is signed AND, when transparency is on,
	// appended to the log in the same operation. The anchor commits to the
	// canonical signed payload, so it survives re-serialization.
	anchorLine := ""
	anchorIdx := int64(-1)
	if tr.Enabled {
		payload, perr := certificate.SignedPayload(cert)
		if perr != nil {
			fatal(fmt.Errorf("certificate payload: %w", perr))
		}
		idx, _, did, aerr := tr.Anchor("certificate", cert.CertificateID, payload)
		if aerr != nil {
			fatal(fmt.Errorf("anchor certificate: %w", aerr))
		}
		if did {
			anchorIdx = idx
			anchorLine = fmt.Sprintf("  anchored   leaf %d in the transparency log", idx)
			if cosig, ok, cerr := tr.Cosign(); cerr != nil {
				fmt.Fprintf(os.Stderr, "warning: witness refused to cosign: %v\n", cerr)
			} else if ok {
				anchorLine += fmt.Sprintf(" · witness cosigned size %d", cosig.TreeSize)
			}
			// Embed the portable proof in the artifact itself, so one shared
			// file verifies with no log access. The bundle is outside the
			// signed payload and, for v3 and older, the HTML seal is outside
			// the document hash, so re-rendering after embedding keeps those
			// certificates valid. v5 signs the seal template and the
			// provenance is part of the seal, so its page stays exactly as
			// signed: the proof travels in the JSON.
			b, berr := tr.Bundle(idx)
			if berr != nil {
				fatal(fmt.Errorf("build transparency bundle: %w", berr))
			}
			cert.Transparency = &b
			if cert.Version != certificate.VersionV5 && cert.Version != certificate.VersionV6 {
				cert.HTML = certificate.HTML(cert)
			}
		}
	}

	stem := strings.TrimSuffix(out, filepath.Ext(out))
	written := []string{}
	write := func(ext string, data []byte) {
		path := stem + ext
		if err := atomicWriteFile(path, data, 0o644); err != nil { // #nosec G306 G703 -- out path is the caller's own CLI output target
			fatal(fmt.Errorf("write %s: %w", path, err))
		}
		written = append(written, path)
	}

	jdata, err := json.MarshalIndent(cert, "", "  ")
	if err != nil {
		fatal(fmt.Errorf("marshal json: %w", err))
	}

	if bundleOut != "" {
		if anchorIdx < 0 {
			fatal(fmt.Errorf("cannot export a bundle: the certificate was not anchored (pass --transparency)"))
		}
		b := *cert.Transparency
		bdata, berr := json.MarshalIndent(b, "", "  ")
		if berr != nil {
			fatal(fmt.Errorf("marshal bundle: %w", berr))
		}
		if err := atomicWriteFile(bundleOut, bdata, 0o644); err != nil { // #nosec G306 G703 -- out path is the caller's own CLI output target
			fatal(fmt.Errorf("write %s: %w", bundleOut, err))
		}
		written = append(written, bundleOut)
	}

	switch strings.ToLower(format) {
	case "json":
		write(".json", jdata)
	case "html":
		write(".html", []byte(certificate.HTML(cert)))
	case "pdf":
		write(".pdf", renderPDF(cert.Assessment, cert))
	case "all":
		write(".json", jdata)
		write(".html", []byte(certificate.HTML(cert)))
		write(".pdf", renderPDF(a, cert))
	default:
		fatal(fmt.Errorf("unknown --format %q (use json, html, pdf, all)", format))
	}

	if evidenceIndex != "" {
		writeEvidenceIndex(cert, evidenceIndex)
		written = append(written, evidenceIndex)
	}

	if quiet {
		_, _ = fmt.Fprintln(os.Stdout, strings.Join(written, " "))
		return
	}

	total := a.Counts.Critical + a.Counts.High + a.Counts.Medium + a.Counts.Low + a.Counts.Info
	fmt.Println("Certificate issued")
	fmt.Println()
	fmt.Printf("  target     %s\n", a.Target)
	fmt.Printf("  result     grade %s · risk %d/100 · %s\n", cert.Assessment.Grade, cert.Assessment.RiskScore, cert.Assessment.Verdict)
	fmt.Printf("  findings   %d (c %d h %d m %d l %d i %d)\n",
		total, a.Counts.Critical, a.Counts.High, a.Counts.Medium, a.Counts.Low, a.Counts.Info)
	fmt.Printf("  signer     %s…\n", firstN(cert.PublicKey, 16))
	fmt.Printf("  key file   %s\n", keyPath)
	if anchorLine != "" {
		fmt.Println(anchorLine)
	}
	fmt.Println()
	fmt.Println("  files")
	for _, p := range written {
		fmt.Printf("    %s\n", p)
	}
	fmt.Println()
	fmt.Println("Verify it (offline, no verification key needed):")
	if hasFile(written, stem+".json") {
		fmt.Printf("  sift verify %s.json\n", stem)
	} else {
		fmt.Printf("  sift verify <certificate>.json\n")
	}
	fmt.Println("  (needs a pinned issuer by default since F-02; see Sift trust add)")
	fmt.Println()
	fmt.Println("Share the .html copy for a printable view; the .json is the proof.")
	fmt.Println("Tip: the dashboard's Certificate page verifies a dropped file and issues from a dropped report.")
}

func hasFile(paths []string, want string) bool {
	for _, p := range paths {
		if p == want {
			return true
		}
	}
	return false
}

func firstN(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func printCertificateGuide(explain bool) {
	fmt.Println(`Sift certificate — signed proof of a security assessment

  ISSUE a certificate from a pentest or templates report:
    Sift certificate pentest.json
    Sift certificate templates.json

  VERIFY a certificate someone sent you:
    Sift certificate cert.json
    Sift certificate cert.pdf

  Re-print a PDF from a certificate:
    Sift certificate cert.json --format pdf --out cert

  ISSUE the institutional ss-cert/v6 format:
    Sift certificate pentest.json --v6

  EMIT a machine-readable evidence index for a v6 certificate:
    Sift certificate pentest.json --v6 --evidence-index index.json
    # per control: status, the evidence that produced it, the tests behind the mapping

  REDACT to a selective-disclosure ss-cert/v7 proof:
    Sift certificate redact --in cert.json --disclose grade,sla,compliance --out proof.json
    Sift certificate proof.json --allow-unpinned     # verify it offline

  EXPORT a sealed certificate to another standard:
    Sift certificate export cert.json --format w3c-vc     # W3C Verifiable Credential 2.0
    Sift certificate export cert.json --format x509-pem   # RFC 5280 + Sift OID 1.3.6.1.4.1.99999.1

  Both forms are the same command: it looks at the file and knows which one
  you meant. No key hunting, no network. A PDF verifies on its own: it carries
  the signed certificate and a digest of the words on its pages, so an edited
  printout fails even when the JSON inside it is untouched.

  Since F-02 (2026-11-20) verification REQUIRES a pinned issuer by default.
  An unpinned signer is INVALID (exit 1). --allow-unpinned relaxes that
  anchor requirement, but a trust store that exists is still enforced: a
  signer it does not trust stays INVALID. To verify with no store at all,
  also point --trust-store at nothing (or run where no store exists).

  First issue creates a persistent sealing key at:
    ` + defaultCertificateKeyPath() + `
  Back that file up if you want to re-seal certificates as the same signer.`)

	if !explain {
		fmt.Println(`
  More:
    Sift certificate --explain          what the certificate proves
    Sift trust add --key issuer.pub --label "School #12"
    Sift certificate cert.json          verify against the pinned issuer (default)
    Sift certificate cert.json --allow-unpinned   explicit legacy opt-out
    Sift pentest --target URL --authorized TICKET --format json`)
		return
	}

	fmt.Println(`
WHAT IT IS
  A certificate is one JSON file containing:
    · the assessment summary (target, grade, risk, findings, coverage),
    · the full printable document,
    · an Ed25519 signature over both.
  Anyone can check it with this binary. They need no key, no network and no
  access to your machine. If a single byte of the assessment or the document
  changes, verification fails.

WHAT IT PROVES — AND WHAT IT DOES NOT
  It proves: this report was sealed by this signing key, the document you
  are reading is the one that was sealed, and — by default — that the signer
  is an issuer you pinned out of band.
  It does not prove: the target is secure, the scan was exhaustive, or that
  a pinned issuer did the work honestly. It is tamper-evident evidence, not
  a warranty. That is why every certificate states the coverage and marks
  untested categories as NOT TESTED instead of inventing a PASS.

WHO ISSUED IT — THE TRUST ANCHOR (F-02: NOW MANDATORY BY DEFAULT)
  A certificate carries the key that signed it, so a passing signature alone
  only proves self-consistency: anyone can mint a keypair and seal any numbers.
  Before 2026-11-20 an unpinned certificate was reported VALID with exit 0;
  that was F-02. Verification now requires a trust anchor by default and an
  unpinned signer is INVALID (exit 1). Pin the issuer's public key once,
  out of band:

    Sift trust add --key school.pub --label "School #12"   # enrol once
    Sift certificate cert.json                             # enforce it (default)

  The pinned set lives at ` + defaultTrustStorePath() + ` and holds public keys
  only, so it is safe to review or commit. After that, a certificate from any
  other key is refused, and every report names the issuer it accepted.

  Precedence: --trust-store wins when given; otherwise the default store is used
  when it exists; with no store the check fails. --allow-unpinned is the explicit
  opt-out that restores the old self-consistency-only behaviour. Passing both
  --allow-unpinned and --require-anchor is a usage error; --require-anchor=false
  is equivalent to --allow-unpinned.

HOW TO OBTAIN ONE
  1. Register the authorization the target owner gave you:
       Sift authorize add --pattern example.com --approver "Owner Name" --ticket TICKET-001
  2. Run the assessment:
       Sift pentest --target https://example.com --authorized TICKET-001 --format json
  3. Seal the report:
       Sift certificate pentest-example.com-....json
  4. Send cert.json (proof) and cert.html (readable copy).

HOW TO VERIFY ONE
  Command line:   Sift certificate cert.json                    # pinned (default)
  Legacy mode:    Sift certificate cert.json --allow-unpinned   # opt-out, F-02
  Other store:    Sift certificate cert.json --trust-store trust.json
  Dashboard:      open the dashboard, Certificate page, drop cert.json
  Exit codes:     0 = VALID, 1 = INVALID (the reason is printed). An unpinned
                  signer is INVALID unless --allow-unpinned was given.

WHERE THE CODE LIVES
  internal/certificate — ss-cert/v1 sign/verify, document binding, HTML/PDF.
  The seal is excluded from the document hash by design, so printing or saving
  the HTML does not change what was signed.)`)
}

// renderPDF renders a printable certificate PDF.
//
// It must never panic on a nil certificate: callers pass nil when they only
// have an assessment to print, and a crash while writing the "readable copy" of
// a signed document is not an acceptable failure mode. Every envelope value is
// therefore read through a nil check, not dereferenced.
// renderPDF returns the printable copy of a certificate.
//
// It delegates to certificate.RenderPDF so the CLI, the dashboard and the
// verifier share one printer. Without a certificate there is nothing to seal;
// the PDF stays printable and verification says so instead of guessing.
func renderPDF(a certificate.Assessment, cert *certificate.Certificate) []byte {
	if cert != nil {
		out, err := certificate.RenderPDF(cert)
		if err != nil {
			fatal(fmt.Errorf("render pdf: %w", err))
		}
		return out
	}
	pdf := certificate.NewPDF()
	for _, line := range certificate.PDFLines(a, nil) {
		pdf.Text(line)
	}
	out, err := pdf.Bytes()
	if err != nil {
		fatal(fmt.Errorf("render pdf: %w", err))
	}
	return out
}

// binaryVersion is the build version stamped into issued certificates.
func binaryVersion() string { return buildVersion }

// displayTime formats an RFC3339 timestamp for human-readable CLI/PDF output
// without appending a redundant "UTC" suffix when the timezone is already present.
func displayTime(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || s == "0001-01-01T00:00:00Z" {
		return "-"
	}
	return s
}

// loadTransparencyPins reads optional pinned log/witness keys.
func loadTransparencyPins(logKeyFile, witnessKeyFile string) (ed25519.PublicKey, ed25519.PublicKey, error) {
	var logKey, witnessKey ed25519.PublicKey
	if logKeyFile != "" {
		k, err := loadPublicKey(logKeyFile)
		if err != nil {
			return nil, nil, fmt.Errorf("log key: %w", err)
		}
		logKey = k
	}
	if witnessKeyFile != "" {
		k, err := loadPublicKey(witnessKeyFile)
		if err != nil {
			return nil, nil, fmt.Errorf("witness key: %w", err)
		}
		witnessKey = k
	}
	return logKey, witnessKey, nil
}

// cmdCertificateRevoke implements `sift certificate revoke <cert.json>`: it
// signs a revocation statement with the issuer key, anchors it when
// transparency is on, and writes the certificate with the proof embedded.

// cmdCertificateExport implements `Sift certificate export <file>`: the
// interoperability exports of a sealed certificate.
func cmdCertificateExport() {
	fs := flag.NewFlagSet("certificate export", flag.ContinueOnError)
	var (
		format  string
		out     string
		keyPath string
	)
	fs.StringVar(&format, "format", "w3c-vc", "export format: w3c-vc (W3C Verifiable Credential 2.0) | x509-pem (RFC 5280 with the Sift OID extension) | bundle (self-verifying evidence zip)")
	fs.StringVar(&out, "out", "", "output file (default: stdout)")
	fs.StringVar(&keyPath, "key", "", "signing key for the credential proof (default: the persistent certificate key)")
	args := parseFlags(fs, os.Args[3:])
	if len(args) == 0 {
		fatal(fmt.Errorf("certificate export: an input certificate file is required"))
	}
	raw, err := os.ReadFile(filepath.Clean(args[0])) // #nosec G304 -- operator-selected input file
	if err != nil {
		fatal(err)
	}
	var cert certificate.Certificate
	if err := json.Unmarshal(raw, &cert); err != nil {
		fatal(fmt.Errorf("read certificate: %w", err))
	}
	if err := certificate.Verify(&cert); err != nil {
		fatal(fmt.Errorf("certificate export: %w", err))
	}

	var data []byte
	switch strings.ToLower(format) {
	case "x509-pem", "x509":
		data, err = certificate.ExportX509PEM(&cert)
	case "w3c-vc", "w3c", "vc":
		if keyPath == "" {
			keyPath = defaultCertificateKeyPath()
		}
		kp, _, kerr := attest.LoadOrCreateKeypairPEM(keyPath)
		if kerr != nil {
			fatal(fmt.Errorf("load signing key: %w", kerr))
		}
		var vc certificate.W3CVC
		vc, err = certificate.ExportW3CVC(&cert, kp)
		if err == nil {
			data, err = json.MarshalIndent(vc, "", "  ")
		}
	case "bundle", "evidence-bundle", "zip":
		if out == "" {
			fatal(fmt.Errorf("certificate export: --format bundle writes binary output; pass --out FILE.zip"))
		}
		if keyPath == "" {
			keyPath = defaultCertificateKeyPath()
		}
		kp, _, kerr := attest.LoadOrCreateKeypairPEM(keyPath)
		if kerr != nil {
			fatal(fmt.Errorf("load signing key: %w", kerr))
		}
		var pdf, pemBytes, vcJSON []byte
		pdf, err = certificate.RenderPDF(&cert)
		if err == nil {
			pemBytes, err = certificate.ExportX509PEM(&cert)
		}
		if err == nil {
			var vc certificate.W3CVC
			vc, err = certificate.ExportW3CVC(&cert, kp)
			if err == nil {
				vcJSON, err = json.MarshalIndent(vc, "", "  ")
			}
		}
		if err == nil {
			data, err = certificate.BuildEvidenceBundle(certificate.EvidenceBundleInput{
				Certificate: &cert,
				PDF:         pdf,
				VCJSON:      vcJSON,
				X509PEM:     pemBytes,
			})
		}
	default:
		fatal(fmt.Errorf("unknown --format %q (use w3c-vc, x509-pem or bundle)", format))
	}
	if err != nil {
		fatal(err)
	}
	if out == "" {
		fmt.Println(string(data))
		return
	}
	if err := atomicWriteFile(out, data, 0o644); err != nil { // #nosec G306 G703 -- operator-selected output path
		fatal(err)
	}
	fmt.Fprintf(os.Stderr, "export written: %s (%s)\n", out, strings.ToLower(format))
}
