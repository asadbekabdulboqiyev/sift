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
	"github.com/asadbekabdulboqiyev/sift/internal/translog"
	"github.com/asadbekabdulboqiyev/sift/internal/transparency"
)

// certificate_verify_cli.go - the verify half of `Sift certificate`:
// file/PDF verification, trust and issuer checks, transparency, revocation
// and the JSON reports. The command dispatch and issuing stay in
// cmd_certificate.go.

func verifyCertificateFile(path string, quiet bool, trustPath string, requireAnchor bool, asJSON bool, reissue, reissueFormat string, tr transparency.Config, bundlePath, logKeyFile, witnessKeyFile, revocationPath, statusListPath, issuerPath, issuerKeyPath string, requireValid bool) {
	data, err := os.ReadFile(filepath.Clean(path)) // #nosec G304 -- path is an operator-selected certificate file
	if err != nil {
		fatal(fmt.Errorf("read certificate: %w", err))
	}

	// An ss-cert/v7 selective-disclosure proof is verified offline from its
	// own embedded key and inclusion proofs; trust policy is applied inside.
	if attest.IsSealedV7(data) {
		verifySealedV7File(path, data, quiet, asJSON, trustPath, requireAnchor)
		return
	}
	if attest.IsRedactedBundle(data) {
		verifyRedactedFile(path, data, quiet, asJSON, trustPath, requireAnchor)
		return
	}

	store, err := loadVerifyTrustStore(trustPath, requireAnchor)
	if err != nil {
		fatal(err)
	}

	// The interoperability exports (W3C VC, X.509 carrier) verify their own
	// proof against the issuer key they embed.
	if verifyExportFile(path, data, store, requireAnchor, quiet) {
		return
	}

	// A rendered HTML certificate carries its signed JSON in the page.
	outerPage := ""
	if trimmed := bytes.TrimSpace(data); len(trimmed) > 0 && trimmed[0] == '<' {
		embedded := certificate.ExtractEmbeddedJSON(data)
		if len(embedded) == 0 {
			fmt.Fprintln(os.Stderr, "INVALID — this HTML page carries no embedded signed certificate")
			exitProcess(1)
		}
		outerPage = string(data)
		data = embedded
	}

	// A printed certificate verifies from the PDF alone: the signed JSON and a
	// digest of the visible text are embedded in the file. Detect it here as
	// well as in detectCertificateInput so `--cert` and `--verify` reach it too.
	if bytes.HasPrefix(data, []byte("%PDF-")) {
		// A PDF already is the printable copy; re-issuing it would only
		// re-render the same pages.
		verifyCertificatePDFFile(path, data, store, requireAnchor, quiet, asJSON, reissue, reissueFormat, tr, bundlePath, logKeyFile, witnessKeyFile, revocationPath, statusListPath, issuerPath, issuerKeyPath, requireValid)
		return
	}

	c, check, err := certificate.VerifyBytesWithTrust(data, store, requireAnchor)
	if err == nil && outerPage != "" {
		err = certificate.VerifyEmbeddedPage(outerPage, c)
	}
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
	// Auto-discover revocation proof/list when not explicitly provided.
	if strings.TrimSpace(revocationPath) == "" {
		if p := path + ".revoked.json"; fileExists(p) {
			revocationPath = p
		}
	}
	if strings.TrimSpace(statusListPath) == "" {
		for _, p := range []string{filepath.Join(filepath.Dir(path), "revocations.json"), filepath.Join(filepath.Dir(path), "status-list.json")} {
			if fileExists(p) {
				statusListPath = p
				break
			}
		}
	}
	rev := checkCertificateRevocation(c, revocationPath, logKey, witnessKey)
	if rev.Present && rev.Error != "" {
		fmt.Fprintln(os.Stderr, "warning: revocation proof ignored:", rev.Error)
	}
	applyCertificateStatusList(&rev, c, statusListPath)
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
	// The lifecycle is stated, never assumed: an unconfirmed revocation is not
	// "active", and an expired certificate is not hidden (integrity is still
	// verifiable; --require-valid is what enforces the window).
	if exp, verr := c.ValidityEndsAt(); verr == nil {
		state := "inside the signed period"
		if time.Now().After(exp) {
			state = "EXPIRED (pass --require-valid to enforce)"
		}
		fmt.Printf("  validity:  %s · %s · ends %s\n", c.ValidityPeriod, state, exp.UTC().Format(time.RFC3339))
	} else {
		fmt.Printf("  validity:  %s (%v)\n", c.ValidityPeriod, verr)
	}
	switch {
	case rev.Revoked:
		fmt.Printf("  revocation: revoked at %s\n", displayTime(rev.RevokedAt))
	case rev.Error != "":
		fmt.Printf("  revocation: proof attached but not verified · status unconfirmed\n")
	default:
		fmt.Printf("  revocation: no proof attached · status unconfirmed\n")
	}
	if rev.StatusListChecked && !rev.Revoked {
		if rev.StatusListError != "" {
			fmt.Printf("  status list: unverified · %s\n", rev.StatusListError)
		} else {
			fmt.Printf("  status list: not revoked as of %s\n", rev.StatusListIssuedAt)
		}
	}
	if iv.Present {
		if iv.Active {
			fmt.Printf("  issuer:    key active in statement %d\n", iv.Sequence)
		} else {
			fmt.Printf("  issuer:    key retired after this signature (statement %d still explains it)\n", iv.Sequence)
		}
	}
	if reissue != "" {
		writeReissued(reissue, reissueFormat, c, nil)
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

// writeReissued writes a verified certificate in the requested format(s).
// --out is honored for every format, never ignored: the JSON is the signed
// record, the HTML is the printable page and the PDF is the sealed sheet.
// pdfBytes is the input PDF when the source was already a printed copy; it is
// copied byte for byte so the verified file (and its PKCS#7 signature, if
// any) is preserved instead of being re-rendered into a look-alike.
func writeReissued(out, format string, c *certificate.Certificate, pdfBytes []byte) {
	if c == nil {
		fatal(fmt.Errorf("nothing to write: the input carries no certificate"))
	}
	format = strings.ToLower(strings.TrimSpace(format))
	if format == "" {
		format = "pdf"
	}
	stem := strings.TrimSuffix(out, filepath.Ext(out))
	var written []string
	write := func(ext string, data []byte) {
		path := stem + ext
		if err := atomicWriteFile(path, data, 0o644); err != nil { // #nosec G306 G703 -- out path is the caller's own CLI output target
			fatal(fmt.Errorf("write %s: %w", path, err))
		}
		written = append(written, path)
	}
	jsonBytes := func() []byte {
		b, err := json.MarshalIndent(c, "", "  ")
		if err != nil {
			fatal(fmt.Errorf("marshal json: %w", err))
		}
		return b
	}
	pdf := func() {
		if pdfBytes != nil {
			write(".pdf", pdfBytes)
			return
		}
		write(".pdf", renderPDF(c.Assessment, c))
	}
	switch format {
	case "json":
		write(".json", jsonBytes())
	case "html":
		write(".html", []byte(certificate.HTML(c)))
	case "pdf":
		pdf()
	case "all":
		write(".json", jsonBytes())
		write(".html", []byte(certificate.HTML(c)))
		pdf()
	default:
		fatal(fmt.Errorf("unknown --format %q (use json, html, pdf, all)", format))
	}
	fmt.Printf("  written:   %s\n", strings.Join(written, " "))
}

// verifyCertificatePDFFile checks a printed certificate: the embedded signed
// JSON must verify, and the text drawn on the pages must hash to the value in
// the seal. The second check is what makes the paper copy answerable — without
// it a valid JSON could be pasted into a PDF that says something else.
func verifyCertificatePDFFile(path string, data []byte, store *attest.TrustStore, requireAnchor, quiet, asJSON bool, reissue, reissueFormat string, tr transparency.Config, bundlePath, logKeyFile, witnessKeyFile, revocationPath, statusListPath, issuerPath, issuerKeyPath string, requireValid bool) {
	// A PDF that carries a signature dictionary must have a valid PKCS#7
	// signature too: /ByteRange covers the file around the placeholder, so an
	// edited CMS blob (or a swapped signature) would otherwise go unnoticed.
	if bytes.Contains(data, []byte("/ByteRange")) {
		if sigErr := certificate.VerifyPDFSignature(data); sigErr != nil {
			err := fmt.Errorf("PDF signature: %w", sigErr)
			if asJSON {
				if emitErr := emitCertificatePDFVerifyJSON(path, nil, err, transparency.Status{}, tr, revocationVerdict{}, issuerVerdict{}); emitErr != nil {
					fmt.Fprintln(os.Stderr, emitErr)
				}
				exitProcess(1)
			}
			fmt.Fprintln(os.Stderr, "INVALID —", err)
			exitProcess(1)
		}
	}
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
	if strings.TrimSpace(revocationPath) == "" {
		if p := path + ".revoked.json"; fileExists(p) {
			revocationPath = p
		}
	}
	if strings.TrimSpace(statusListPath) == "" {
		for _, p := range []string{filepath.Join(filepath.Dir(path), "revocations.json"), filepath.Join(filepath.Dir(path), "status-list.json")} {
			if fileExists(p) {
				statusListPath = p
				break
			}
		}
	}
	rev := checkCertificateRevocation(res.Certificate, revocationPath, logKey, witnessKey)
	if rev.Present && rev.Error != "" {
		fmt.Fprintln(os.Stderr, "warning: revocation proof ignored:", rev.Error)
	}
	applyCertificateStatusList(&rev, res.Certificate, statusListPath)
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
	// The lifecycle is stated, never assumed: an unconfirmed revocation is not
	// "active", and an expired certificate is not hidden (integrity is still
	// verifiable; --require-valid is what enforces the window).
	if exp, verr := c.ValidityEndsAt(); verr == nil {
		state := "inside the signed period"
		if time.Now().After(exp) {
			state = "EXPIRED (pass --require-valid to enforce)"
		}
		fmt.Printf("  validity:  %s · %s · ends %s\n", c.ValidityPeriod, state, exp.UTC().Format(time.RFC3339))
	} else {
		fmt.Printf("  validity:  %s (%v)\n", c.ValidityPeriod, verr)
	}
	switch {
	case rev.Revoked:
		fmt.Printf("  revocation: revoked at %s\n", displayTime(rev.RevokedAt))
	case rev.Error != "":
		fmt.Printf("  revocation: proof attached but not verified · status unconfirmed\n")
	default:
		fmt.Printf("  revocation: no proof attached · status unconfirmed\n")
	}
	if iv.Present {
		if iv.Active {
			fmt.Printf("  issuer:    key active in statement %d\n", iv.Sequence)
		} else {
			fmt.Printf("  issuer:    key retired after this signature (statement %d still explains it)\n", iv.Sequence)
		}
	}
	if reissue != "" {
		writeReissued(reissue, reissueFormat, c, data)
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
	// StatusList is present when an issuer-signed status list was supplied:
	// its signed timestamp, and why it could not be used when that is the case.
	StatusListIssuedAt string `json:"status_list_issued_at,omitempty"`
	StatusListError    string `json:"status_list_error,omitempty"`
	// RevocationStatus is "revoked" only when a proof verified; otherwise
	// "unconfirmed". A missing proof is not proof that nothing was revoked.
	RevocationStatus string `json:"revocation_status,omitempty"`
	// ValidityEndsAt is signed_at + validity_period; Expired says whether it
	// has passed. Neither changes `valid`: integrity is forever.
	ValidityEndsAt string `json:"validity_ends_at,omitempty"`
	Expired        bool   `json:"expired"`
	Error          string `json:"error,omitempty"`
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
	// StatusListChecked is set when an issuer-signed status list was
	// supplied; StatusListIssuedAt is its signed timestamp and
	// StatusListError says why it could not be used.
	StatusListChecked  bool
	StatusListIssuedAt string
	StatusListError    string
}

// checkCertificateStatusList checks cert against an issuer-signed status list
// (the CRL-like snapshot the dashboard serves): the list must parse and verify,
// and it must be signed by the certificate's own issuer key. It is offline by
// definition - the list is a file the operator carries.
func checkCertificateStatusList(c *certificate.Certificate, path string) revocationVerdict {
	raw, err := os.ReadFile(filepath.Clean(path)) // #nosec G304 -- operator-selected status list
	if err != nil {
		return revocationVerdict{Present: true, Error: err.Error()}
	}
	list, err := revocation.ParseStatusList(raw)
	if err != nil {
		return revocationVerdict{Present: true, Error: err.Error()}
	}
	if err := list.VerifySignature(); err != nil {
		return revocationVerdict{Present: true, Error: err.Error()}
	}
	if !strings.EqualFold(list.IssuerKey, c.PublicKey) {
		return revocationVerdict{Present: true, Error: "the list is signed by a different key, not this certificate's issuer"}
	}
	at, err := list.IssuedAtTime()
	if err != nil {
		return revocationVerdict{Present: true, Error: err.Error()}
	}
	return revocationVerdict{Present: true, Revoked: list.IsRevoked(c.CertificateID), StatusListIssuedAt: at.Format(time.RFC3339)}
}

// applyCertificateStatusList folds a status list verdict into rev, so every
// surface (text, JSON) reports the same lifecycle.
func applyCertificateStatusList(rev *revocationVerdict, c *certificate.Certificate, path string) {
	if path == "" || c == nil {
		return
	}
	sl := checkCertificateStatusList(c, path)
	rev.StatusListChecked = sl.Present
	rev.StatusListIssuedAt = sl.StatusListIssuedAt
	rev.StatusListError = sl.Error
	if sl.Error != "" {
		fmt.Fprintln(os.Stderr, "warning: status list ignored:", sl.Error)
	}
	if sl.Revoked && !rev.Revoked {
		rev.Revoked = true
		rev.Reason = "listed in the issuer's status list"
		rev.RevokedAt = sl.StatusListIssuedAt
	}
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
func fileExists(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	_, err := os.Stat(path)
	return err == nil
}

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
	if c != nil && c.Version != "" {
		out.Format = c.Version
	}
	if c != nil {
		if exp, verr := c.ValidityEndsAt(); verr == nil {
			out.ValidityEndsAt = exp.UTC().Format(time.RFC3339)
			out.Expired = time.Now().After(exp)
		}
	}
	out.RevocationStatus = "unconfirmed"
	if rev.Revoked {
		out.RevocationStatus = "revoked"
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
	if rev.StatusListChecked {
		out.StatusListIssuedAt = rev.StatusListIssuedAt
		out.StatusListError = rev.StatusListError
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
