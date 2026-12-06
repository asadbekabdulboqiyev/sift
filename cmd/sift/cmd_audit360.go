package main

// cmd_audit360.go — verify a sealed Sift 360° audit report.
//
// 360° audits are produced by the dashboard (POST /api/audit-360). The report
// JSON carries an Ed25519 seal over a canonical digest of its own payload, so a
// shared report can be checked without the dashboard, without the signing key
// and without the network.
//
//	Sift audit360 verify report.json
//	Sift audit360 verify report.json --key <signer-pubkey-hex>
//
// The second form is the one that answers "who produced this?": the key is
// recorded inside the signed payload, so a verifier that only reads it proves
// internal consistency. Pinning a key you obtained out of band is what turns
// the check into an attribution.

import (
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

	"github.com/asadbekabdulboqiyev/sift/internal/audit360"
	"github.com/asadbekabdulboqiyev/sift/internal/revocation"
	"github.com/asadbekabdulboqiyev/sift/internal/translog"
	"github.com/asadbekabdulboqiyev/sift/internal/transparency"
)

// maxAudit360ReportBytes caps a report file so a malformed or hostile input
// cannot make the verifier allocate without bound.
const maxAudit360ReportBytes = 32 << 20

// audit360VerifyJSON is the machine-readable verdict.
type audit360VerifyJSON struct {
	Valid             bool   `json:"valid"`
	Format            string `json:"format"`
	Report            string `json:"report"`
	Target            string `json:"target,omitempty"`
	Timestamp         string `json:"timestamp,omitempty"`
	RiskLevel         string `json:"risk_level,omitempty"`
	ResilienceScore   int    `json:"resilience_score"`
	CertificateID     string `json:"certificate_id,omitempty"`
	SignerKey         string `json:"signer_key,omitempty"`
	SignerFingerprint string `json:"signer_fingerprint,omitempty"`
	KeyPinned         bool   `json:"key_pinned"`
	// Transparency is the inclusion-proof verdict for the sealed report.
	Transparency     *audit360TransparencyJSON `json:"transparency,omitempty"`
	IssuerVerified   bool                      `json:"issuer_verified,omitempty"`
	IssuerSequence   int64                     `json:"issuer_sequence,omitempty"`
	IssuerError      string                    `json:"issuer_error,omitempty"`
	Revoked          bool                      `json:"revoked"`
	RevocationReason string                    `json:"revocation_reason,omitempty"`
	RevokedAt        string                    `json:"revoked_at,omitempty"`
	RevocationLogged bool                      `json:"revocation_logged,omitempty"`
	RevocationError  string                    `json:"revocation_error,omitempty"`
	Error            string                    `json:"error,omitempty"`
}

type audit360TransparencyJSON struct {
	Present  bool   `json:"present"`
	Anchored bool   `json:"anchored"`
	Verified bool   `json:"verified"`
	Required bool   `json:"required"`
	Index    int64  `json:"index,omitempty"`
	TreeSize int64  `json:"tree_size,omitempty"`
	Status   string `json:"status"`
}

func cmdAudit360() {
	args := os.Args[2:]
	if len(args) == 0 {
		printAudit360Guide()
		return
	}
	sub := args[0]
	switch sub {
	case "help", "-h", "--help":
		printAudit360Guide()
		return
	case "verify":
		cmdAudit360Verify(args[1:])
		return
	case "gate":
		cmdAudit360Gate(args[1:])
		return
	default:
		fmt.Fprintf(os.Stderr, "error: unknown audit360 subcommand %q (use: verify|gate)\n", sub)
		exitProcess(2)
	}
}

func cmdAudit360Verify(args []string) {
	fs := flag.NewFlagSet("audit360 verify", flag.ContinueOnError)
	var (
		key            string
		asJSON         bool
		quiet          bool
		trRequire      bool
		logKeyFile     string
		witKeyFile     string
		revocationPath string
		issuerPath     string
		issuerKeyPath  string
	)
	fs.StringVar(&key, "key", "", "pin the signer public key (hex) the report must carry")
	fs.BoolVar(&trRequire, "require-transparency", false, "fail unless the sealed report is anchored and its inclusion proof verifies")
	fs.StringVar(&logKeyFile, "log-key", "", "pin the transparency log public key (hex or PEM) for the embedded proof")
	fs.StringVar(&witKeyFile, "witness-key", "", "pin the witness public key (hex or PEM) for the embedded proof")
	fs.StringVar(&revocationPath, "revocation", "", "external revocation proof to check against this report")
	fs.StringVar(&issuerPath, "issuer-statement", "", "issuer statement (or chain) that must list this report's signing key as active")
	fs.StringVar(&issuerKeyPath, "issuer-key", "", "pin the issuer key (hex or PEM) the statement chain must start with")
	fs.BoolVar(&asJSON, "json", false, "machine-readable verdict")
	fs.BoolVar(&quiet, "quiet", false, "print nothing on success")

	// Go's flag package stops at the first non-flag argument, so the natural
	// `verify report.json --key <hex>` would silently drop the flags. Keep
	// parsing after each positional so flag order does not change the verdict —
	// a verification command that ignores a flag is worse than one that rejects
	// it.
	var positional []string
	rest := args
	for {
		if err := fs.Parse(rest); err != nil {
			exitProcess(2)
		}
		if fs.NArg() == 0 {
			break
		}
		positional = append(positional, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	if len(positional) > 1 {
		fmt.Fprintf(os.Stderr, "error: unexpected arguments: %s\n", strings.Join(positional[1:], " "))
		exitProcess(2)
	}
	path := ""
	if len(positional) == 1 {
		path = positional[0]
	}
	if path == "" {
		fmt.Fprintln(os.Stderr, "error: no report file\n\n  Sift audit360 verify report.json")
		exitProcess(2)
	}
	verifyAudit360File(path, key, asJSON, quiet, trRequire, logKeyFile, witKeyFile, revocationPath, issuerPath, issuerKeyPath)
}

func verifyAudit360File(path, pinnedKey string, asJSON, quiet bool, trRequire bool, logKeyFile, witKeyFile, revocationPath, issuerPath, issuerKeyPath string) {
	out := audit360VerifyJSON{
		Format:    "sift.audit360/v2",
		Report:    path,
		KeyPinned: strings.TrimSpace(pinnedKey) != "",
	}

	raw, err := readAudit360Report(path)
	if err != nil {
		emitAudit360Verify(out, err, asJSON, quiet)
		exitProcess(1)
	}
	// The dashboard's JSON download wraps the sealed report in
	// {"job_id", "state", "report"}. Verify the inner object: the wrapper is
	// unsigned transport metadata, and unmarshalling it as a bare report would
	// silently drop the seal fields and report a genuine report as INVALID.
	// Bare reports keep working exactly as before.
	if inner, ok, err := unwrapAudit360Download(raw); err != nil {
		emitAudit360Verify(out, fmt.Errorf("parse report: %w", err), asJSON, quiet)
		exitProcess(1)
	} else if ok {
		raw = inner
	}
	var report audit360.Audit360Report
	if err := json.Unmarshal(raw, &report); err != nil {
		emitAudit360Verify(out, fmt.Errorf("parse report: %w", err), asJSON, quiet)
		exitProcess(1)
	}
	out.Target = report.TargetURL
	out.Timestamp = report.Timestamp
	out.RiskLevel = report.RiskLevel
	out.ResilienceScore = report.ResilienceScore
	out.CertificateID = report.CertificateID

	check, err := audit360.VerifyReport(&report, pinnedKey)
	checkSignerKey := ""
	if check != nil {
		checkSignerKey = check.SignerKey
		out.SignerKey = check.SignerKey
		out.SignerFingerprint = check.Fingerprint
		out.CertificateID = check.CertificateID
	}
	if err != nil {
		emitAudit360Verify(out, err, asJSON, quiet)
		exitProcess(1)
	}
	// Second axis: the seal must hold AND, when required, the report must be
	// provably logged. The anchor commits to the seal payload, so a re-wrapped
	// download still matches.
	tr := transparency.FromEnv()
	if trRequire {
		tr.Require = true
	}
	payload, perr := audit360.SealPayload(&report)
	if perr != nil {
		emitAudit360Verify(out, fmt.Errorf("transparency: %w", perr), asJSON, quiet)
		exitProcess(1)
	}
	logKey, witnessKey, kerr := loadTransparencyPins(logKeyFile, witKeyFile)
	if kerr != nil {
		emitAudit360Verify(out, kerr, asJSON, quiet)
		exitProcess(1)
	}
	if issuerPath != "" {
		pub, perr := hex.DecodeString(checkSignerKey)
		if perr != nil || len(pub) != ed25519.PublicKeySize {
			emitAudit360Verify(out, fmt.Errorf("report signer key is malformed"), asJSON, quiet)
			exitProcess(1)
		}
		at := time.Now()
		if report.Timestamp != "" {
			if ts, terr := time.Parse(time.RFC3339, report.Timestamp); terr == nil {
				at = ts
			}
		}
		iv := checkIssuerKey(issuerPath, issuerKeyPath, checkSignerKey, report.CertificateID, "audit360", at)
		out.IssuerVerified = iv.Verified
		out.IssuerSequence = iv.Sequence
		out.IssuerError = iv.Error
		if iv.Error != "" {
			out.Valid = false
			emitAudit360Verify(out, fmt.Errorf("issuer statement: %s", iv.Error), asJSON, quiet)
			exitProcess(1)
		}
	}
	rev := checkAudit360Revocation(&report, checkSignerKey, revocationPath, logKey, witnessKey)
	if rev.Revoked {
		out.Valid = false
		out.Revoked = true
		out.RevocationReason = rev.Reason
		out.RevokedAt = rev.RevokedAt
		out.RevocationLogged = rev.Logged
		out.Error = "report has been revoked"
		if asJSON {
			emitAudit360Verify(out, nil, asJSON, quiet)
		} else {
			fmt.Fprintf(os.Stderr, "REVOKED — report %s was revoked at %s\n", report.CertificateID, audit360Display(rev.RevokedAt))
			if rev.Reason != "" {
				fmt.Fprintf(os.Stderr, "  reason: %s\n", rev.Reason)
			}
			if rev.Logged {
				fmt.Fprintln(os.Stderr, "  the revocation statement is logged in the transparency log")
			}
		}
		exitProcess(1)
	}
	if rev.Present && rev.Error != "" {
		fmt.Fprintln(os.Stderr, "warning: revocation proof ignored:", rev.Error)
	}
	var st transparency.Status
	var terr error
	if report.Transparency != nil {
		st = transparency.Status{
			Present:  true,
			Anchored: true,
			Index:    report.Transparency.LeafIndex,
			TreeSize: report.Transparency.TreeHead.TreeSize,
		}
		if err := translog.VerifyBundle(*report.Transparency, payload, logKey, witnessKey, false); err != nil {
			terr = err
		} else {
			st.Verified = true
		}
	} else {
		st, terr = tr.Check(payload)
	}
	if terr != nil {
		emitAudit360Verify(out, fmt.Errorf("transparency: %w", terr), asJSON, quiet)
		exitProcess(1)
	}
	if st.Present || tr.Enabled || tr.Require {
		out.Transparency = &audit360TransparencyJSON{
			Present: st.Present, Anchored: st.Anchored, Verified: st.Verified,
			Required: tr.Require, Index: st.Index, TreeSize: st.TreeSize, Status: st.Describe(),
		}
	}
	if !tr.OK(st) {
		emitAudit360Verify(out, fmt.Errorf("report is not anchored in the transparency log (required)"), asJSON, quiet)
		exitProcess(1)
	}

	out.Valid = true
	emitAudit360Verify(out, nil, asJSON, quiet)
}

// readAudit360Report reads a report file with a hard size cap.
//
// The limit is applied to the read, not just to a stat before it, so a file
// that grows between the check and the read cannot slip past it.
// audit360DownloadEnvelope is the shape of the dashboard's JSON/Signed-JSON
// download. Audit360Report has neither a job_id nor a report field, so the two
// together identify the wrapper without ever matching a bare report.
type audit360DownloadEnvelope struct {
	JobID  string          `json:"job_id"`
	State  string          `json:"state"`
	Report json.RawMessage `json:"report"`
}

// unwrapAudit360Download returns the inner sealed report when raw is a
// dashboard download. ok is false for a bare report (the original format), so
// old files still verify. Only the inner object is passed to the verifier: the
// wrapper's job_id/state are not signed and carry no evidence.
func unwrapAudit360Download(raw []byte) (inner []byte, ok bool, err error) {
	var env audit360DownloadEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, false, err
	}
	if env.JobID == "" || len(env.Report) == 0 {
		return raw, false, nil
	}
	return env.Report, true, nil
}

func readAudit360Report(path string) ([]byte, error) {
	f, err := os.Open(filepath.Clean(path)) // #nosec G304 -- path is an operator-selected report file
	if err != nil {
		return nil, fmt.Errorf("read report: %w", err)
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxAudit360ReportBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read report: %w", err)
	}
	if len(data) > maxAudit360ReportBytes {
		return nil, fmt.Errorf("read report: file is larger than %d bytes", maxAudit360ReportBytes)
	}
	return data, nil
}

func emitAudit360Verify(out audit360VerifyJSON, verifyErr error, asJSON, quiet bool) {
	if verifyErr != nil {
		out.Valid = false
		out.Error = verifyErr.Error()
	}
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			fatal(err)
		}
		return
	}
	if verifyErr != nil {
		fmt.Fprintln(os.Stderr, "INVALID —", verifyErr)
		if out.SignerKey != "" {
			fmt.Fprintf(os.Stderr, "  signer:  %s\n", out.SignerFingerprint)
		}
		return
	}
	if quiet {
		return
	}
	fmt.Println("VALID — sift.audit360/v2 Ed25519 sealed report")
	fmt.Printf("  target:    %s\n", audit360Display(out.Target))
	fmt.Printf("  audited:   %s\n", audit360Display(out.Timestamp))
	fmt.Printf("  risk:      %s (resilience %d/100)\n", audit360Display(out.RiskLevel), out.ResilienceScore)
	fmt.Printf("  report id: %s\n", audit360Display(out.CertificateID))
	fmt.Printf("  signer:    %s\n", audit360Display(out.SignerFingerprint))
	if out.Transparency != nil {
		fmt.Printf("  log:       %s\n", out.Transparency.Status)
	}
	if !out.KeyPinned {
		fmt.Println()
		fmt.Println("The signer key is recorded inside the signed payload, so this proves the")
		fmt.Println("report is intact — not who produced it. Pin the key to check attribution:")
		fmt.Println("  Sift audit360 verify report.json --key <signer-pubkey-hex>")
	}
}

func audit360Display(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func printAudit360Guide() {
	fmt.Fprint(os.Stderr, `Sift audit360 — verify or gate a sealed Sift 360° audit report

 USAGE
   Sift audit360 verify report.json [flags]
   Sift audit360 gate   report.json [flags]

 VERIFY FLAGS
   --key <hex>   pin the signer public key the report must carry
   --json        machine-readable verdict
   --quiet       print nothing on success

 GATE FLAGS (CI/CD quality gate)
   --min-score N        fail if resilience score is below N
   --max-risk LEVEL     fail if risk exceeds LEVEL (low|moderate|high|critical)
   --key <hex>          pin signer public key
   --json               machine-readable verdict
   --quiet              print nothing on pass

 WHAT IS CHECKED
   The report is sealed with Ed25519 over a SHA-256 digest of a canonical
   payload (sift.audit360/v2), and the certificate id is that digest's first
   16 bytes. Verification recomputes both from the report body, so any edit
   to a score, a finding or a note fails the check.

   The signer key travels inside the signed payload. Without --key the answer
   is "this file is intact". With --key the answer is also "and it came from
   the key I already trust".

 360° audits are run from the dashboard (POST /api/audit-360); download the
 report as signed JSON and verify it anywhere.
`)
}

// checkAudit360Revocation verifies an embedded or supplied revocation proof for
// a sealed report against the report's own signer key.
func checkAudit360Revocation(report *audit360.Audit360Report, signerKeyHex, proofPath string, logKey, witnessKey ed25519.PublicKey) revocationVerdict {
	var p *revocation.Proof
	if proofPath != "" {
		raw, err := os.ReadFile(filepath.Clean(proofPath)) // #nosec G304 -- operator-selected proof
		if err != nil {
			return revocationVerdict{Present: true, Error: err.Error()}
		}
		var ext revocation.Proof
		if err := json.Unmarshal(raw, &ext); err != nil {
			return revocationVerdict{Present: true, Error: "parse revocation proof: " + err.Error()}
		}
		p = &ext
	} else if report.Revocation != nil {
		p = report.Revocation
	}
	if p == nil {
		return revocationVerdict{}
	}
	payload, err := audit360.SealPayload(report)
	if err != nil {
		return revocationVerdict{Present: true, Error: err.Error()}
	}
	return verifyRevocationProof(p, "audit360", report.CertificateID, payload, signerKeyHex, logKey, witnessKey)
}
