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
//	Sift certificate cert.pdf --allow-unpinned  # explicit legacy opt-out
//	Sift certificate --explain              # plain-English explanation
//
// The old flag forms still work (`--from`, `--verify --cert`); nothing that
// scripts already use was removed. F-02 (2026-11-20): --require-anchor is ON by
// default, so an unpinned signer is INVALID unless --allow-unpinned is passed.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
	"github.com/asadbekabdulboqiyev/sift/internal/issuer"
	"github.com/asadbekabdulboqiyev/sift/internal/report"
	"github.com/asadbekabdulboqiyev/sift/internal/revocation"
	"github.com/asadbekabdulboqiyev/sift/internal/translog"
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
		issuerPath     string
		issuerKeyPath  string
		requireValid   bool
	)

	fs := flag.NewFlagSet("certificate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	fs.StringVar(&from, "from", "", "pentest JSON report to certify (optional: a positional file is auto-detected)")
	fs.StringVar(&out, "out", "cert", "output certificate stem (json/html/pdf derived from it)")
	fs.StringVar(&format, "format", "all", "output format: json, html, pdf, all")
	fs.StringVar(&keyPath, "key", "", "Ed25519 keypair PEM that seals the certificate (default: persistent key in the Sift home)")
	fs.StringVar(&issuer, "issuer", "Sift assessment", "certificate issuer name")
	fs.BoolVar(&verify, "verify", false, "force verify mode")
	fs.StringVar(&certPath, "cert", "", "certificate file to verify")
	fs.BoolVar(&explain, "explain", false, "explain what the certificate is and how to get/check one")
	fs.BoolVar(&quiet, "quiet", false, "only print the result, not the next steps")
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
	fs.StringVar(&issuerPath, "issuer-statement", "", "issuer statement (or chain) that must list this certificate's signing key as active")
	fs.StringVar(&issuerKeyPath, "issuer-key", "", "pin the issuer key (hex or PEM) the statement chain must start with")
	fs.BoolVar(&requireValid, "require-valid", false, "fail unless the certificate is inside its signed validity period (opt-in: certificates stay verifiable as evidence)")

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
	reissue := ""
	if !asJSON && (outSet || (formatSet && (format == "pdf" || format == "all"))) {
		reissue = out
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
		verifyCertificateFile(certPath, quiet, trustPath, anchorRequired, asJSON, reissue, tr, bundlePath, logKeyFile, witnessKeyFile, revocationPath, issuerPath, issuerKeyPath, requireValid)
		return
	}

	if from == "" {
		fatal(fmt.Errorf("no input file. Try:\n  Sift certificate pentest.json    # issue\n  Sift certificate cert.json       # verify\n  Sift certificate --explain      # what is this?"))
	}

	issueCertificate(from, out, format, keyPath, issuer, quiet, tr, bundleOut)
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

func verifyCertificateFile(path string, quiet bool, trustPath string, requireAnchor bool, asJSON bool, reissue string, tr transparency.Config, bundlePath, logKeyFile, witnessKeyFile, revocationPath, issuerPath, issuerKeyPath string, requireValid bool) {
	data, err := os.ReadFile(filepath.Clean(path)) // #nosec G304 -- path is an operator-selected certificate file
	if err != nil {
		fatal(fmt.Errorf("read certificate: %w", err))
	}

	store, err := loadVerifyTrustStore(trustPath, requireAnchor)
	if err != nil {
		fatal(err)
	}

	// A rendered HTML certificate carries its signed JSON in the page.
	if trimmed := bytes.TrimSpace(data); len(trimmed) > 0 && trimmed[0] == '<' {
		embedded := certificate.ExtractEmbeddedJSON(data)
		if len(embedded) == 0 {
			fmt.Fprintln(os.Stderr, "INVALID — this HTML page carries no embedded signed certificate")
			exitProcess(1)
		}
		data = embedded
	}

	// A printed certificate verifies from the PDF alone: the signed JSON and a
	// digest of the visible text are embedded in the file. Detect it here as
	// well as in detectCertificateInput so `--cert` and `--verify` reach it too.
	if bytes.HasPrefix(data, []byte("%PDF-")) {
		// A PDF already is the printable copy; re-issuing it would only
		// re-render the same pages.
		verifyCertificatePDFFile(path, data, store, requireAnchor, quiet, asJSON, tr, bundlePath, logKeyFile, witnessKeyFile, revocationPath, issuerPath, issuerKeyPath, requireValid)
		return
	}

	c, check, err := certificate.VerifyBytesWithTrust(data, store, requireAnchor)
	if err != nil {
		if asJSON {
			if emitErr := emitCertificateVerifyJSON(path, nil, check, err, transparency.Status{}, tr, revocationVerdict{}, issuerVerdict{}); emitErr != nil {
				fmt.Fprintln(os.Stderr, emitErr)
			}
			exitProcess(1)
		}
		fmt.Fprintln(os.Stderr, "INVALID —", err)
		exitProcess(1)
	}

	// Second axis of validity: the signature must hold AND, when required,
	// the certificate must be provably logged. A forged log entry cannot
	// satisfy the inclusion proof against the signed tree head.
	logKey, witnessKey, kerr := loadTransparencyPins(logKeyFile, witnessKeyFile)
	if kerr != nil {
		fatal(kerr)
	}
	rev := checkCertificateRevocation(c, revocationPath, logKey, witnessKey)
	if rev.Present && rev.Error != "" {
		fmt.Fprintln(os.Stderr, "warning: revocation proof ignored:", rev.Error)
	}
	iv := checkIssuerStatement(c, issuerPath, issuerKeyPath)
	if iv.Error != "" {
		if asJSON {
			if err := emitCertificateVerifyJSON(path, c, check, nil, transparency.Status{}, tr, rev, iv); err != nil {
				fatal(err)
			}
		} else {
			fmt.Fprintln(os.Stderr, "INVALID — issuer statement: "+iv.Error)
		}
		exitProcess(1)
	}
	if rev.Revoked {
		if asJSON {
			if err := emitCertificateVerifyJSON(path, c, check, nil, transparency.Status{}, tr, rev, iv); err != nil {
				fatal(err)
			}
		} else {
			fmt.Fprintf(os.Stderr, "REVOKED — certificate %s was revoked at %s\n", c.CertificateID, displayTime(rev.RevokedAt))
			if rev.Reason != "" {
				fmt.Fprintf(os.Stderr, "  reason: %s\n", rev.Reason)
			}
			if rev.Logged {
				fmt.Fprintln(os.Stderr, "  the revocation statement is logged in the transparency log")
			}
		}
		exitProcess(1)
	}
	st, stErr := certificateTransparency(c, tr, bundlePath, logKey, witnessKey)
	if stErr != nil {
		fatal(fmt.Errorf("transparency: %w", stErr))
	}
	if !tr.OK(st) && !asJSON {
		fmt.Fprintln(os.Stderr, "INVALID — certificate is not anchored in the transparency log (required by --require-transparency)")
		fmt.Fprintln(os.Stderr, "  "+st.Describe())
		exitProcess(1)
	}
	if verr := requireValidity(c, requireValid); verr != nil {
		if asJSON {
			if err := emitCertificateVerifyJSON(path, c, check, verr, st, tr, rev, iv); err != nil {
				fatal(err)
			}
		} else {
			fmt.Fprintln(os.Stderr, "INVALID — "+verr.Error())
		}
		exitProcess(1)
	}

	if asJSON {
		if err := emitCertificateVerifyJSON(path, c, check, nil, st, tr, rev, iv); err != nil {
			fatal(err)
		}
		if !tr.OK(st) {
			exitProcess(1)
		}
		return
	}

	a := c.Assessment
	total := a.Counts.Critical + a.Counts.High + a.Counts.Medium + a.Counts.Low + a.Counts.Info
	fmt.Printf("VALID — %s Ed25519 certificate\n", c.Version)
	fmt.Printf("  target:    %s\n", a.Target)
	fmt.Printf("  grade:     %s\n", a.Grade)
	fmt.Printf("  verdict:   %s\n", a.Verdict)
	fmt.Printf("  risk:      %d/100\n", a.RiskScore)
	fmt.Printf("  findings:  %d (c %d h %d m %d l %d i %d)\n",
		total, a.Counts.Critical, a.Counts.High, a.Counts.Medium, a.Counts.Low, a.Counts.Info)
	fmt.Printf("  signer:    %s...\n", firstN(c.PublicKey, 16))
	fmt.Printf("  issuer:    %s\n", certificateIssuerLine(check))
	fmt.Printf("  signed at: %s\n", displayTime(c.SignedAt))
	fmt.Printf("  log:       %s\n", st.Describe())
	if iv.Present {
		if iv.Active {
			fmt.Printf("  issuer:    key active in statement %d\n", iv.Sequence)
		} else {
			fmt.Printf("  issuer:    key retired after this signature (statement %d still explains it)\n", iv.Sequence)
		}
	}
	if reissue != "" {
		pdfPath := strings.TrimSuffix(reissue, filepath.Ext(reissue)) + ".pdf"
		if err := atomicWriteFile(pdfPath, renderPDF(c.Assessment, c), 0o644); err != nil { // #nosec G306 G703 -- out path is the caller's own CLI output target
			fatal(fmt.Errorf("write %s: %w", pdfPath, err))
		}
		fmt.Printf("  reprinted: %s (sealed PDF, verifies on its own)\n", pdfPath)
	}

	if quiet {
		return
	}
	fmt.Println()
	fmt.Println("The seal covers the assessment above and the rendered document body.")
	fmt.Println("Editing either one makes this check fail; verification needs no key and no network.")
	if c.HTML != "" {
		fmt.Println("The printable copy is inside the JSON (\"html\" field).")
	}
	if !check.Trusted() {
		fmt.Println()
		fmt.Println("Who signed this is not established: the certificate carries its own signer key.")
		if !requireAnchor {
			fmt.Println("This passed only because --allow-unpinned was given (F-02 opt-out); by default it is INVALID.")
		}
		fmt.Println("To check identity, pin the issuer once and verify again (the default):")
		fmt.Println("  Sift trust add --key <issuer.pub> --label \"<name>\"")
		fmt.Printf("  Sift certificate %s\n", path)
	}
}

// verifyCertificatePDFFile checks a printed certificate: the embedded signed
// JSON must verify, and the text drawn on the pages must hash to the value in
// the seal. The second check is what makes the paper copy answerable — without
// it a valid JSON could be pasted into a PDF that says something else.
func verifyCertificatePDFFile(path string, data []byte, store *attest.TrustStore, requireAnchor, quiet, asJSON bool, tr transparency.Config, bundlePath, logKeyFile, witnessKeyFile, revocationPath, issuerPath, issuerKeyPath string, requireValid bool) {
	res, err := certificate.VerifyPDF(data, store, requireAnchor)
	if err != nil {
		if asJSON {
			if emitErr := emitCertificatePDFVerifyJSON(path, res, err, transparency.Status{}, tr, revocationVerdict{}, issuerVerdict{}); emitErr != nil {
				fmt.Fprintln(os.Stderr, emitErr)
			}
			exitProcess(1)
		}
		fmt.Fprintln(os.Stderr, "INVALID —", err)
		exitProcess(1)
	}

	logKey, witnessKey, kerr := loadTransparencyPins(logKeyFile, witnessKeyFile)
	if kerr != nil {
		fatal(kerr)
	}
	rev := checkCertificateRevocation(res.Certificate, revocationPath, logKey, witnessKey)
	if rev.Present && rev.Error != "" {
		fmt.Fprintln(os.Stderr, "warning: revocation proof ignored:", rev.Error)
	}
	iv := checkIssuerStatement(res.Certificate, issuerPath, issuerKeyPath)
	if iv.Error != "" {
		if asJSON {
			if err := emitCertificatePDFVerifyJSON(path, res, nil, transparency.Status{}, tr, rev, iv); err != nil {
				fatal(err)
			}
		} else {
			fmt.Fprintln(os.Stderr, "INVALID — issuer statement: "+iv.Error)
		}
		exitProcess(1)
	}
	if rev.Revoked {
		if asJSON {
			if err := emitCertificatePDFVerifyJSON(path, res, nil, transparency.Status{}, tr, rev, iv); err != nil {
				fatal(err)
			}
		} else {
			fmt.Fprintf(os.Stderr, "REVOKED — certificate %s was revoked at %s\n", res.Certificate.CertificateID, displayTime(rev.RevokedAt))
			if rev.Reason != "" {
				fmt.Fprintf(os.Stderr, "  reason: %s\n", rev.Reason)
			}
		}
		exitProcess(1)
	}
	st, stErr := certificateTransparency(res.Certificate, tr, bundlePath, logKey, witnessKey)
	if stErr != nil {
		fatal(fmt.Errorf("transparency: %w", stErr))
	}
	if !tr.OK(st) && !asJSON {
		fmt.Fprintln(os.Stderr, "INVALID — certificate is not anchored in the transparency log (required by --require-transparency)")
		fmt.Fprintln(os.Stderr, "  "+st.Describe())
		exitProcess(1)
	}
	if verr := requireValidity(res.Certificate, requireValid); verr != nil {
		if asJSON {
			if err := emitCertificatePDFVerifyJSON(path, res, verr, st, tr, rev, iv); err != nil {
				fatal(err)
			}
		} else {
			fmt.Fprintln(os.Stderr, "INVALID — "+verr.Error())
		}
		exitProcess(1)
	}

	if asJSON {
		if err := emitCertificatePDFVerifyJSON(path, res, nil, st, tr, rev, iv); err != nil {
			fatal(err)
		}
		if !tr.OK(st) {
			exitProcess(1)
		}
		return
	}

	c := res.Certificate
	a := c.Assessment
	total := a.Counts.Critical + a.Counts.High + a.Counts.Medium + a.Counts.Low + a.Counts.Info
	fmt.Printf("VALID — %s Ed25519 certificate (printed copy)\n", c.Version)
	fmt.Printf("  target:    %s\n", a.Target)
	fmt.Printf("  grade:     %s\n", a.Grade)
	fmt.Printf("  verdict:   %s\n", a.Verdict)
	fmt.Printf("  risk:      %d/100\n", a.RiskScore)
	fmt.Printf("  findings:  %d (c %d h %d m %d l %d i %d)\n",
		total, a.Counts.Critical, a.Counts.High, a.Counts.Medium, a.Counts.Low, a.Counts.Info)
	fmt.Printf("  signer:    %s...\n", firstN(c.PublicKey, 16))
	fmt.Printf("  issuer:    %s\n", certificateIssuerLine(res.Check))
	fmt.Printf("  signed at: %s\n", displayTime(c.SignedAt))
	fmt.Printf("  page text: the certificate's own rendering (%s...)\n", firstN(res.RenderedSHA256, 16))
	fmt.Printf("  page objects: identical to the document this certificate renders (%d objects)\n", res.ObjectsChecked)
	fmt.Printf("  log:       %s\n", st.Describe())
	if iv.Present {
		if iv.Active {
			fmt.Printf("  issuer:    key active in statement %d\n", iv.Sequence)
		} else {
			fmt.Printf("  issuer:    key retired after this signature (statement %d still explains it)\n", iv.Sequence)
		}
	}
	if quiet {
		return
	}
	fmt.Println()
	fmt.Println("This PDF carries the signed certificate, and its pages are compared with")
	fmt.Println("the pages that certificate renders to — object by object, so a drawing, a")
	fmt.Println("hex string or a swapped font is caught along with the words. Editing the")
	fmt.Println("file, or rebuilding it around a real certificate, fails: the page must be")
	fmt.Println("the sealed document, not merely agree with a digest stored beside it.")
	fmt.Println("Verification needs no key, no network and no side file.")
	if !res.Check.Trusted() {
		fmt.Println()
		fmt.Println("Who signed this is not established: the certificate carries its own signer key.")
		if !requireAnchor {
			fmt.Println("This passed only because --allow-unpinned was given (F-02 opt-out); by default it is INVALID.")
		}
		fmt.Println("To check identity, pin the issuer once and verify again (the default):")
		fmt.Println("  Sift trust add --key <issuer.pub> --label \"<name>\"")
		fmt.Printf("  Sift certificate %s\n", path)
	}
}

// requireValidity applies --require-valid: a verified certificate outside its
// signed validity period is reported INVALID. Certificates are evidence and
// stay verifiable forever, so this is opt-in policy, never the default.
func requireValidity(c *certificate.Certificate, required bool) error {
	if !required || c == nil {
		return nil
	}
	return c.ValidityAt(time.Now())
}

// certificateIssuerLine renders the identity half of a certificate report.
func certificateIssuerLine(check certificate.TrustCheck) string {
	fp := check.Fingerprint()
	switch check.Status {
	case attest.IssuerPinned:
		if check.Label != "" {
			return fmt.Sprintf("%s (pinned) %s", check.Label, fp)
		}
		return fmt.Sprintf("%s (pinned)", fp)
	case attest.IssuerUnpinned:
		return fmt.Sprintf("%s (unpinned: no trust store configured)", fp)
	case attest.IssuerUntrusted:
		return fmt.Sprintf("%s (UNTRUSTED: not in the trust store)", fp)
	default:
		return fp
	}
}

// certificateVerifyJSON is the machine-readable certificate report. The
// identity fields are separate from `valid` on purpose: a file can be internally
// consistent (valid) while its signer is not established (issuer_trust).
type certificateVerifyJSON struct {
	Valid             bool           `json:"valid"`
	Format            string         `json:"format"`
	Certificate       string         `json:"certificate"`
	CertificateID     string         `json:"certificate_id,omitempty"`
	Target            string         `json:"target,omitempty"`
	Grade             string         `json:"grade,omitempty"`
	Verdict           string         `json:"verdict,omitempty"`
	RiskScore         int            `json:"risk_score,omitempty"`
	IssuerName        string         `json:"issuer_name,omitempty"`
	SignerKey         string         `json:"signer_key,omitempty"`
	SignerFingerprint string         `json:"signer_fingerprint,omitempty"`
	IssuerTrust       string         `json:"issuer_trust,omitempty"`
	IssuerLabel       string         `json:"issuer_label,omitempty"`
	SignedAt          string         `json:"signed_at,omitempty"`
	PDF               *pdfVerifyJSON `json:"pdf,omitempty"`
	// Transparency reports whether the certificate is provably logged. It is
	// present when a log exists on this machine or the operator asked for it.
	Transparency *transparencyJSON `json:"transparency,omitempty"`
	// Issuer is present when an issuer statement was supplied.
	IssuerVerified bool   `json:"issuer_verified,omitempty"`
	IssuerSequence int64  `json:"issuer_sequence,omitempty"`
	IssuerError    string `json:"issuer_error,omitempty"`
	// Revocation is present when the artifact carries or was given a
	// revocation proof. Revoked is only true when that proof verifies.
	Revoked          bool   `json:"revoked"`
	RevocationReason string `json:"revocation_reason,omitempty"`
	RevokedAt        string `json:"revoked_at,omitempty"`
	RevocationLogged bool   `json:"revocation_logged,omitempty"`
	RevocationError  string `json:"revocation_error,omitempty"`
	Error            string `json:"error,omitempty"`
}

// transparencyJSON is the inclusion-proof verdict for one certificate.
type transparencyJSON struct {
	Enabled  bool `json:"enabled"`
	Required bool `json:"required"`
	Present  bool `json:"present"`
	Anchored bool `json:"anchored"`
	Verified bool `json:"verified"`
	// Pinned distinguishes "verified against a caller-pinned log key" from
	// TOFU self-consistency (Verified with no pinned key). Consumers making
	// trust decisions must require Pinned.
	Pinned   bool   `json:"pinned"`
	Index    int64  `json:"index,omitempty"`
	TreeSize int64  `json:"tree_size,omitempty"`
	Status   string `json:"status"`
}

// pdfVerifyJSON reports the page-text binding for a printed certificate.
type pdfVerifyJSON struct {
	RenderedSHA256 string `json:"rendered_sha256,omitempty"`
	SealSHA256     string `json:"seal_sha256,omitempty"`
	// ExpectedSHA256 is what the embedded certificate renders to, computed by
	// the verifier. A page can match its seal and still differ from this: that
	// is a rebuilt file, not an intact one.
	ExpectedSHA256              string `json:"expected_sha256,omitempty"`
	RenderedMatches             bool   `json:"rendered_matches"`
	RenderingMatchesCertificate bool   `json:"rendering_matches_certificate"`
	// ObjectsMatchesCertificate is the stronger half: every object a reader can
	// reach is byte-identical to the object the certificate renders to. The
	// text digest cannot see a drawing operator, a hex string or a swapped
	// font; this can, because it compares the document, not the words.
	ObjectsMatchesCertificate bool `json:"objects_match_certificate"`
	// ObjectsChecked is how many objects were compared, so a reader of the JSON
	// can tell a one-page pass from a pass over a long annex.
	ObjectsChecked int `json:"objects_checked,omitempty"`
}

func emitCertificateVerifyJSON(path string, c *certificate.Certificate, check certificate.TrustCheck, verifyErr error, st transparency.Status, tr transparency.Config, rev revocationVerdict, iv issuerVerdict) error {
	return writeCertificateVerifyJSON(certificateVerifyReport(path, c, check, verifyErr, st, tr, rev, iv))
}

// emitCertificatePDFVerifyJSON is the same report for a printed certificate,
// with the page-text binding attached. `valid` stays the verdict on the whole
// file: a page whose text no longer matches the seal is not valid, even though
// its embedded certificate is.
func emitCertificatePDFVerifyJSON(path string, res *certificate.PDFVerifyResult, verifyErr error, st transparency.Status, tr transparency.Config, rev revocationVerdict, iv issuerVerdict) error {
	var c *certificate.Certificate
	check := certificate.TrustCheck{}
	if res != nil {
		c = res.Certificate
		check = res.Check
	}
	out := certificateVerifyReport(path, c, check, verifyErr, st, tr, rev, iv)
	out.PDF = &pdfVerifyJSON{}
	if res != nil {
		out.PDF.RenderedSHA256 = res.RenderedSHA256
		out.PDF.SealSHA256 = res.SealRenderedSHA256
		out.PDF.ExpectedSHA256 = res.ExpectedRenderedSHA256
		out.PDF.RenderedMatches = res.RenderedMatch
		out.PDF.RenderingMatchesCertificate = res.RenderingMatchesCertificate
		out.PDF.ObjectsMatchesCertificate = res.ObjectsMatchCertificate
		out.PDF.ObjectsChecked = res.ObjectsChecked
	}
	return writeCertificateVerifyJSON(out)
}

// certificateTransparency checks whether c is anchored in the log and its
// inclusion proof holds. It never creates a log, so a plain verification is
// side-effect free. When bundlePath is set the proof is checked offline from
// the bundle instead, which works on a machine that has no log at all.
func certificateTransparency(c *certificate.Certificate, tr transparency.Config, bundlePath string, logKey, witnessKey ed25519.PublicKey) (transparency.Status, error) {
	if c == nil {
		return transparency.Status{}, nil
	}
	payload, err := certificate.SignedPayload(c)
	if err != nil {
		return transparency.Status{}, err
	}
	if bundlePath == "" {
		if c.Transparency != nil {
			st := transparency.Status{
				Present:  true,
				Anchored: true,
				Pinned:   logKey != nil,
				Index:    c.Transparency.LeafIndex,
				TreeSize: c.Transparency.TreeHead.TreeSize,
			}
			if err := translog.VerifyBundle(*c.Transparency, payload, logKey, witnessKey, false); err != nil {
				return st, err
			}
			st.Verified = true
			return st, nil
		}
		return tr.Check(payload)
	}
	raw, err := os.ReadFile(filepath.Clean(bundlePath)) // #nosec G304 -- operator-selected bundle file
	if err != nil {
		return transparency.Status{}, fmt.Errorf("read bundle: %w", err)
	}
	var b translog.Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return transparency.Status{}, fmt.Errorf("parse bundle: %w", err)
	}
	st := transparency.Status{
		Present:  true,
		Anchored: true,
		Pinned:   logKey != nil,
		Index:    b.LeafIndex,
		TreeSize: b.TreeHead.TreeSize,
	}
	if err := translog.VerifyBundle(b, payload, logKey, witnessKey, false); err != nil {
		return st, err
	}
	st.Verified = true
	return st, nil
}

func transparencyJSONOf(st transparency.Status, tr transparency.Config) *transparencyJSON {
	return &transparencyJSON{
		Enabled:  tr.Enabled,
		Required: tr.Require,
		Present:  st.Present,
		Anchored: st.Anchored,
		Verified: st.Verified,
		Pinned:   st.Pinned,
		Index:    st.Index,
		TreeSize: st.TreeSize,
		Status:   st.Describe(),
	}
}

// issuerVerdict is the result of checking a certificate against an issuer
// statement chain.
type issuerVerdict struct {
	Present  bool
	Verified bool
	Active   bool // the key is usable right now, not just for the old signature
	Sequence int64
	Error    string
}

// checkIssuerStatement verifies an issuer chain and that the certificate's
// signing key is active in it at the certificate's signing time. A rotated-in
// key is accepted; a superseded or compromised one is not.
func checkIssuerStatement(c *certificate.Certificate, statementPath, pinnedKeyFile string) issuerVerdict {
	if statementPath == "" {
		return issuerVerdict{}
	}
	at := time.Now()
	if c.SignedAt != "" {
		if t, err := time.Parse(time.RFC3339, c.SignedAt); err == nil {
			at = t
		}
	}
	return checkIssuerKey(statementPath, pinnedKeyFile, c.PublicKey, c.CertificateID, "certificate", at)
}

// checkIssuerKey verifies an issuer chain and that keyHex is active in it at
// time at. It is shared by certificate and audit360 verification.
func checkIssuerKey(statementPath, pinnedKeyFile, keyHex, artifactID, kind string, at time.Time) issuerVerdict {
	v := issuerVerdict{Present: true}
	chain, err := readStatementChain(statementPath)
	if err != nil {
		v.Error = err.Error()
		return v
	}
	if err := issuer.VerifyChain(chain); err != nil {
		v.Error = err.Error()
		return v
	}
	var pinned string
	if pinnedKeyFile != "" {
		pub, err := loadPublicKey(pinnedKeyFile)
		if err != nil {
			v.Error = err.Error()
			return v
		}
		pinned = hex.EncodeToString(pub)
	}
	if !issuer.Trusted(chain, "", pinned) {
		v.Error = "the issuer chain does not start with the pinned key"
		return v
	}
	last := chain[len(chain)-1]
	v.Sequence = last.Sequence
	if !issuer.KeyUsable(chain, keyHex, at) {
		v.Error = fmt.Sprintf("%s signer %s is not active in the issuer statement", kind, firstN(keyHex, 16))
		return v
	}
	_ = artifactID
	v.Verified = true
	v.Active = issuer.KeyUsable(chain, keyHex, time.Now())
	return v
}

// revocationVerdict is the result of checking a revocation proof.
type revocationVerdict struct {
	Present   bool
	Revoked   bool
	Reason    string
	RevokedAt string
	Logged    bool
	Error     string
}

// checkCertificateRevocation verifies an embedded or externally supplied
// revocation proof. A statement only counts when it matches this certificate,
// is signed by the certificate's own issuer key, and any inclusion proof holds.
func checkCertificateRevocation(c *certificate.Certificate, proofPath string, logKey, witnessKey ed25519.PublicKey) revocationVerdict {
	var p *revocation.Proof
	if proofPath != "" {
		raw, err := os.ReadFile(filepath.Clean(proofPath)) // #nosec G304 -- operator-selected proof file
		if err != nil {
			return revocationVerdict{Present: true, Error: err.Error()}
		}
		var ext revocation.Proof
		if err := json.Unmarshal(raw, &ext); err != nil {
			return revocationVerdict{Present: true, Error: "parse revocation proof: " + err.Error()}
		}
		p = &ext
	} else if c.Revocation != nil {
		p = c.Revocation
	}
	if p == nil {
		return revocationVerdict{}
	}
	payload, err := certificate.SignedPayload(c)
	if err != nil {
		return revocationVerdict{Present: true, Error: err.Error()}
	}
	return verifyRevocationProof(p, "certificate", c.CertificateID, payload, c.PublicKey, logKey, witnessKey)
}

// verifyRevocationProof checks a loaded proof against one artifact.
func verifyRevocationProof(p *revocation.Proof, kind, id string, payload []byte, issuerKeyHex string, logKey, witnessKey ed25519.PublicKey) revocationVerdict {
	v := revocationVerdict{Present: true, Reason: p.Statement.Reason, RevokedAt: p.Statement.RevokedAt, Logged: p.Logged()}
	pub, err := hex.DecodeString(issuerKeyHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		v.Error = "artifact signer key is malformed"
		return v
	}
	if err := p.Verify(kind, id, payload, ed25519.PublicKey(pub), logKey, witnessKey); err != nil {
		v.Error = err.Error()
		return v
	}
	v.Revoked = true
	return v
}

// certificateVerifyReport fills the fields shared by the JSON and PDF reports.
func certificateVerifyReport(path string, c *certificate.Certificate, check certificate.TrustCheck, verifyErr error, st transparency.Status, tr transparency.Config, rev revocationVerdict, iv issuerVerdict) certificateVerifyJSON {
	out := certificateVerifyJSON{
		Valid:             verifyErr == nil && tr.OK(st) && !rev.Revoked && (iv.Error == "" || iv.Verified),
		Format:            certificate.Version,
		Certificate:       path,
		SignerKey:         check.Key,
		SignerFingerprint: check.Fingerprint(),
		IssuerTrust:       string(check.Status),
		IssuerLabel:       check.Label,
	}
	if iv.Present {
		out.IssuerVerified = iv.Verified
		out.IssuerSequence = iv.Sequence
		out.IssuerError = iv.Error
	}
	if rev.Present {
		out.Revoked = rev.Revoked
		out.RevocationReason = rev.Reason
		out.RevokedAt = rev.RevokedAt
		out.RevocationLogged = rev.Logged
		out.RevocationError = rev.Error
	}
	if st.Present || tr.Enabled || tr.Require {
		out.Transparency = transparencyJSONOf(st, tr)
		if verifyErr == nil && !tr.OK(st) {
			out.Error = "certificate is not anchored in the transparency log (required)"
		}
	}
	if c != nil {
		out.CertificateID = c.CertificateID
		out.Target = c.Assessment.Target
		out.Grade = c.Assessment.Grade
		out.Verdict = c.Assessment.Verdict
		out.RiskScore = c.Assessment.RiskScore
		out.IssuerName = c.Assessment.Issuer
		out.SignedAt = c.SignedAt
	}
	if verifyErr != nil {
		out.Error = verifyErr.Error()
	}
	return out
}

func writeCertificateVerifyJSON(out certificateVerifyJSON) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

func issueCertificate(from, out, format, keyPath, issuer string, quiet bool, tr transparency.Config, bundleOut string) {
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

	if keyPath == "" {
		keyPath = defaultCertificateKeyPath()
	}
	kp, created, err := attest.LoadOrCreateKeypairPEM(keyPath)
	if err != nil {
		fatal(fmt.Errorf("load sealing key: %w", err))
	}
	if created && !quiet {
		fmt.Fprintf(os.Stderr, "sealing key created: %s (mode 0600)\n", keyPath)
	}

	cert, err := certificate.Issue(kp, a, "", "")
	if err != nil {
		fatal(fmt.Errorf("sign certificate: %w", err))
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
			// signed payload and the HTML seal is outside the document hash,
			// so re-rendering after embedding keeps the certificate valid.
			b, berr := tr.Bundle(idx)
			if berr != nil {
				fatal(fmt.Errorf("build transparency bundle: %w", berr))
			}
			cert.Transparency = &b
			cert.HTML = certificate.HTML(cert)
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

	if quiet {
		_, _ = fmt.Fprintln(os.Stdout, strings.Join(written, " "))
		return
	}

	total := a.Counts.Critical + a.Counts.High + a.Counts.Medium + a.Counts.Low + a.Counts.Info
	fmt.Println("Certificate issued")
	fmt.Println()
	fmt.Printf("  target     %s\n", a.Target)
	fmt.Printf("  result     grade %s · risk %d/100 · %s\n", a.Grade, a.RiskScore, a.Verdict)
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
		fmt.Printf("  Sift certificate %s.json\n", stem)
	} else {
		fmt.Printf("  Sift certificate <certificate>.json\n")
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

  Both forms are the same command: it looks at the file and knows which one
  you meant. No key hunting, no network. A PDF verifies on its own: it carries
  the signed certificate and a digest of the words on its pages, so an edited
  printout fails even when the JSON inside it is untouched.

  Since F-02 (2026-11-20) verification REQUIRES a pinned issuer by default.
  An unpinned signer is INVALID (exit 1). For the old self-consistency-only
  check, opt out explicitly with --allow-unpinned.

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
func cmdCertificateRevoke() {
	fs := flag.NewFlagSet("certificate revoke", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	var (
		keyPath   string
		reason    string
		out       string
		trEnabled bool
		trWitness bool
	)
	fs.StringVar(&keyPath, "key", "", "issuer Ed25519 keypair PEM (default: persistent key in the Sift home)")
	fs.StringVar(&reason, "reason", "", "why the certificate is revoked")
	fs.StringVar(&out, "out", "", "output file (default: <certificate>.revoked.json)")
	fs.BoolVar(&trEnabled, "transparency", false, "anchor the revocation statement in the transparency log")
	fs.BoolVar(&trWitness, "witness", false, "cosign the transparency tree head after anchoring")
	if err := fs.Parse(os.Args[3:]); err != nil {
		fatal(fmt.Errorf("certificate revoke: %w", err))
	}
	path := fs.Arg(0)
	// Go's flag package stops at the first positional, so flags written after
	// the certificate path must be parsed again.
	if trailing := fs.Args(); len(trailing) > 1 && strings.HasPrefix(trailing[1], "-") {
		if err := fs.Parse(trailing[1:]); err != nil {
			fatal(fmt.Errorf("certificate revoke: %w", err))
		}
	}
	if path == "" {
		fatal(fmt.Errorf("usage: sift certificate revoke <cert.json> --key <issuer.pem> [--reason R] [--out F] [--transparency]"))
	}
	raw, err := os.ReadFile(filepath.Clean(path)) // #nosec G304 -- operator-selected certificate
	if err != nil {
		fatal(fmt.Errorf("read certificate: %w", err))
	}
	var cert certificate.Certificate
	if err := json.Unmarshal(raw, &cert); err != nil {
		fatal(fmt.Errorf("parse certificate: %w", err))
	}
	if err := certificate.Verify(&cert); err != nil {
		fatal(fmt.Errorf("refusing to revoke an invalid certificate: %w", err))
	}
	usedDefaultKey := keyPath == ""
	if usedDefaultKey {
		keyPath = defaultCertificateKeyPath()
	}
	kp, _, err := attest.LoadOrCreateKeypairPEM(keyPath)
	if err != nil {
		fatal(fmt.Errorf("load issuer key: %w", err))
	}
	if hex.EncodeToString(kp.Public) != cert.PublicKey {
		// Rotation archives the retired key beside the current one
		// ("<key>.<first-16-hex>.pem") so pre-rotation certificates can
		// still be revoked. With the default key, fall back to the
		// archive for this certificate's signer (full key must match);
		// an explicit --key is never overridden.
		revoked := false
		if usedDefaultKey && len(cert.PublicKey) >= 16 {
			if akp, aerr := attest.LoadKeypairPEM(keyPath + "." + strings.ToLower(cert.PublicKey)[:16] + ".pem"); aerr == nil &&
				strings.EqualFold(hex.EncodeToString(akp.Public), cert.PublicKey) {
				kp = akp
				revoked = true
			}
		}
		if !revoked {
			fatal(fmt.Errorf("this key did not issue the certificate (issuer %s…)", firstN(cert.PublicKey, 16)))
		}
	}
	payload, err := certificate.SignedPayload(&cert)
	if err != nil {
		fatal(err)
	}
	stmt, err := revocation.Sign(kp, "certificate", cert.CertificateID, payload, reason, time.Now())
	if err != nil {
		fatal(err)
	}
	tr := transparency.FromEnv()
	if trEnabled {
		tr.Enabled = true
	}
	if trWitness {
		tr.Witness = true
	}
	proof := revocation.Proof{Statement: stmt}
	if tr.Enabled {
		idx, _, did, aerr := tr.Anchor("revocation", cert.CertificateID, stmt.Marshal())
		if aerr != nil {
			fatal(fmt.Errorf("anchor revocation: %w", aerr))
		}
		if did {
			if _, _, cerr := tr.Cosign(); cerr != nil {
				fmt.Fprintf(os.Stderr, "warning: witness refused to cosign: %v\n", cerr)
			}
			b, berr := tr.Bundle(idx)
			if berr != nil {
				fatal(fmt.Errorf("revocation bundle: %w", berr))
			}
			proof.Bundle = &b
		}
	}
	cert.Revocation = &proof
	cert.HTML = certificate.HTML(&cert)

	outPath := out
	if outPath == "" {
		outPath = strings.TrimSuffix(path, filepath.Ext(path)) + ".revoked.json"
	}
	data, err := json.MarshalIndent(cert, "", "  ")
	if err != nil {
		fatal(err)
	}
	if err := atomicWriteFile(outPath, data, 0o644); err != nil { // #nosec G306 G703 -- caller-selected output
		fatal(err)
	}
	fmt.Printf("Revoked %s\n", cert.CertificateID)
	if reason != "" {
		fmt.Printf("  reason: %s\n", reason)
	}
	fmt.Printf("  proof:  %s\n", outPath)
	fmt.Printf("  logged: %v\n", proof.Logged())
}
