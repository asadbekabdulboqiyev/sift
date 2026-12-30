package main

// cmd_verify.go — the Sift command surface: keygen and verify.
//
// These two commands are the whole user-facing protocol. keygen makes a
// coordinator's digital seal (an Ed25519 keypair in PEM); verify replays every
// check from scratch and exits 0 when the evidence is valid and 1 when it is
// not, so a CI pipeline can block on the result.
//
//	exit status
//	  0   the bundle is valid
//	  1   the bundle is invalid, or the command could not run (fail closed)
//
// F-02 (2026-11-20): --require-anchor is ON by default. A pack whose signer is
// not in a trust store is INVALID (exit 1) unless the operator explicitly opts
// out with --allow-unpinned. The library default (attest.VerifyOptions) is
// unchanged; this is a CLI policy decision.

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/shared"
)

// cmdKeygen implements: Sift keygen --out <file>
//
// It writes an unencrypted Ed25519 keypair as PEM (PKCS#8 private key followed
// by the PKIX public key) with mode 0600 and prints the public key as lowercase
// hex, which is the value a bundle carries and an auditor can pin.
func cmdKeygen() {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	out := fs.String("out", "", "path to write the Ed25519 keypair (required unless --signer is used)")
	force := fs.Bool("force", false, "overwrite an existing key file")
	signerRef := fs.String("signer", "", "resolve an external signer (file://, vault://, awskms://, pkcs11://) and print its key instead of generating a local one")

	if err := fs.Parse(os.Args[2:]); err != nil {
		if err == flag.ErrHelp {
			keygenUsage()
			return
		}
		keygenUsage()
		exitProcess(1)
	}
	// --signer inspects an existing identity: no key file is written.
	if ref := strings.TrimSpace(*signerRef); ref != "" {
		if fs.NArg() > 0 {
			keygenUsage()
			exitProcess(1)
		}
		s, err := attest.ResolveSigner(context.Background(), ref)
		if err != nil {
			fatal(err)
		}
		if pub := s.PublicKey(); pub != nil {
			fmt.Printf("public key: %s\n", attest.PublicKeyHexAny(pub))
		}
		fmt.Printf("key id: %s\n", s.KeyID())
		return
	}
	if strings.TrimSpace(*out) == "" || fs.NArg() > 0 {
		keygenUsage()
		exitProcess(1)
	}
	if !*force {
		if _, err := os.Stat(*out); err == nil {
			fatal(fmt.Errorf("keygen: %s already exists; use --force to overwrite it", *out))
		}
	}

	kp, err := attest.GenerateKeypair()
	if err != nil {
		fatal(err)
	}
	if err := attest.SaveKeypairPEM(kp, *out); err != nil {
		fatal(err)
	}

	fmt.Printf("public key: %s\n", attest.PublicKeyHex(kp.Public))
	fmt.Fprintf(os.Stderr, "keypair written to %s (private key mode 0600, unencrypted)\n", *out)
}

// cmdVerify implements: Sift verify --bundle <file> [--samples <file>]
//
// It loads the bundle, optionally loads the sidecar under explicit limits, and
// runs attest.Verify. Human output summarises the outcome; --json emits a
// machine-readable object. The process exits 0 only when every check passed.
func cmdVerify() {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	bundlePath := fs.String("bundle", "", "path to bundle.json (required)")
	samplesPath := fs.String("samples", "", "path to the sidecar samples.jsonl (optional)")
	asJSON := fs.Bool("json", false, "emit a machine-readable JSON object")
	maxPerWorker := fs.Int("max-samples-per-worker", 0, "per-worker record limit (0 = built-in default)")
	maxTotal := fs.Int("max-samples", 0, "whole-file record limit (0 = built-in default)")
	proofLimit := fs.Int("proof-limit", 0, "SHA-256 budget for inclusion-proof verification (0 = built-in default)")
	skipCI := fs.Bool("skip-ci", false, "skip confidence-interval recomputation")
	expectKey := fs.String("expect-key", "", "pin the coordinator public key (lowercase hex) out of band")
	targetKey := fs.String("target-key", "", "pin the target witness public key (lowercase hex); without it the witness is self-asserted")
	trustStorePath := fs.String("trust-store", "", "issuer trust store (JSON file or key directory); default: $SIFT_HOME/trust.json when it exists")
	// F-02: secure default. --allow-unpinned is the explicit, recorded opt-out.
	requireAnchor := fs.Bool("require-anchor", true, "require a trust anchor (default); fail unless the signing key is in the trust store")
	allowUnpinned := fs.Bool("allow-unpinned", false, "explicitly allow an unpinned signer (disables --require-anchor)")
	crlPath := fs.String("crl", "", "issuer-signed status list (CRL) to check an auto-detected certificate against")

	if err := fs.Parse(os.Args[2:]); err != nil {
		if err == flag.ErrHelp {
			verifyUsage()
			return
		}
		if verifyJSONRequested(os.Args[2:]) {
			emitVerifyCLIErrorJSON(err)
		} else {
			verifyUsage()
		}
		exitProcess(1)
	}
	// `sift verify <file>`: auto-detect and verify a certificate, PDF, VC,
	// X.509 PEM or audit log. The --bundle path keeps its exact behavior.
	//
	// Go's flag package stops at the first positional, so flags written after
	// the file (`verify cert.json --crl list.json`) are still in the argument
	// list: lift them out and parse again, keeping the file.
	autoPath := ""
	if fs.NArg() > 0 {
		autoPath = fs.Arg(0)
		if fs.NArg() > 1 && strings.HasPrefix(fs.Arg(1), "-") {
			if err := fs.Parse(fs.Args()[1:]); err != nil {
				if verifyJSONRequested(os.Args[2:]) {
					emitVerifyCLIErrorJSON(err)
				} else {
					verifyUsage()
				}
				exitProcess(1)
			}
			// A leftover operand after the flags means the invocation was
			// ambiguous (verify <file> --json junk): keep the historical error.
			if fs.NArg() > 0 {
				autoPath = ""
			}
		} else if fs.NArg() > 1 {
			autoPath = ""
		}
	}
	if strings.TrimSpace(*bundlePath) == "" && autoPath != "" {
		requireSet := false
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "require-anchor" {
				requireSet = true
			}
		})
		anchorRequired, aerr := resolveAnchorPolicy(*requireAnchor, *allowUnpinned, requireSet)
		if aerr != nil {
			if *asJSON {
				emitVerifyCLIErrorJSON(aerr)
			} else {
				fmt.Fprintln(os.Stderr, "verify:", aerr)
				verifyUsage()
			}
			exitProcess(1)
		}
		autoVerify(autoPath, *expectKey, *crlPath, *trustStorePath, anchorRequired)
		return
	}
	if strings.TrimSpace(*bundlePath) == "" || fs.NArg() > 0 {
		if *asJSON {
			emitVerifyCLIErrorJSON(fmt.Errorf("verify: --bundle is required"))
		} else {
			verifyUsage()
		}
		exitProcess(1)
	}

	requireSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "require-anchor" {
			requireSet = true
		}
	})
	anchorRequired, err := resolveAnchorPolicy(*requireAnchor, *allowUnpinned, requireSet)
	if err != nil {
		if *asJSON {
			emitVerifyCLIErrorJSON(err)
		} else {
			fmt.Fprintln(os.Stderr, "verify:", err)
			verifyUsage()
		}
		exitProcess(1)
	}

	bundle, err := attest.LoadBundle(*bundlePath)
	if err != nil {
		if *asJSON {
			emitVerifyCLIErrorJSON(err)
		} else {
			fatal(err)
		}
		exitProcess(1)
	}

	if key := strings.TrimSpace(*expectKey); key != "" {
		if !strings.EqualFold(key, bundle.Signature.Key) {
			err := fmt.Errorf("verify: bundle coordinator key %q does not match the pinned key %q", bundle.Signature.Key, key)
			if *asJSON {
				emitVerifyCLIErrorJSON(err)
			} else {
				fatal(err)
			}
			exitProcess(1)
		}
	}

	var samples map[string][]attest.Record
	var loadStats attest.SampleLoadStats
	trustStore, err := loadVerifyTrustStore(*trustStorePath, anchorRequired)
	if err != nil {
		if *asJSON {
			emitVerifyCLIErrorJSON(err)
		} else {
			fatal(err)
		}
		exitProcess(1)
	}
	if p := strings.TrimSpace(*samplesPath); p != "" {
		opts := attest.DefaultSampleLoadOptions()
		if *maxPerWorker > 0 {
			opts.MaxSamplesPerWorker = *maxPerWorker
		}
		if *maxTotal > 0 {
			opts.MaxSamplesTotal = *maxTotal
		}
		samples, loadStats, err = attest.LoadSamples(p, opts)
		if err != nil {
			if *asJSON {
				emitVerifyCLIErrorJSON(err)
			} else {
				fatal(err)
			}
			exitProcess(1)
		}
	}

	res := attest.VerifyWith(bundle, samples, attest.VerifyOptions{
		MaxSamplesPerWorker: *maxPerWorker,
		MaxSamplesTotal:     *maxTotal,
		ProofVerifyLimit:    *proofLimit,
		SkipCICheck:         *skipCI,
		TrustStore:          trustStore,
		RequireTrustAnchor:  anchorRequired,
		TargetKey:           strings.TrimSpace(*targetKey),
	})

	if *asJSON {
		if err := emitVerifyJSON(res, *bundlePath, *samplesPath, loadStats); err != nil {
			emitVerifyCLIErrorJSON(err)
			exitProcess(1)
		}
	} else {
		printVerifyHuman(res, *bundlePath, *samplesPath, loadStats)
	}

	if !res.Valid {
		exitProcess(1)
	}
}

func verifyJSONRequested(args []string) bool {
	for _, a := range args {
		if a == "--json" || a == "-json" || strings.HasPrefix(a, "--json=") {
			return true
		}
	}
	return false
}

func emitVerifyCLIErrorJSON(err error) {
	msg := "unknown error"
	if err != nil {
		msg = err.Error()
	}
	out := map[string]any{
		"valid": false,
		"error": msg,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(out)
}

// verifyJSONError mirrors attest.CheckError for the JSON output.
type verifyJSONError struct {
	Worker string `json:"worker,omitempty"`
	Check  string `json:"check"`
	Detail string `json:"detail"`
	Index  *int64 `json:"index,omitempty"`
}

// verifyJSON is the machine-readable verification report.
type verifyJSON struct {
	Valid          bool              `json:"valid"`
	Format         string            `json:"format"`
	Bundle         string            `json:"bundle"`
	BundleDigest   string            `json:"bundle_digest,omitempty"`
	IssuerKey      string            `json:"issuer_key,omitempty"`
	IssuerLabel    string            `json:"issuer_label,omitempty"`
	IssuerTrust    string            `json:"issuer_trust,omitempty"`
	Sidecar        string            `json:"sidecar,omitempty"`
	SamplesAbsent  bool              `json:"samples_absent"`
	Workers        int               `json:"workers"`
	WorkersOK      int               `json:"workers_ok"`
	SamplesTotal   int               `json:"samples_total"`
	ChecksRun      int               `json:"checks_run"`
	ChecksFailed   int               `json:"checks_failed"`
	ProofsVerified int               `json:"proofs_verified"`
	NonCanonical   int               `json:"non_canonical_lines,omitempty"`
	Errors         []verifyJSONError `json:"errors,omitempty"`
	Warnings       []string          `json:"warnings,omitempty"`
}

func emitVerifyJSON(res attest.VerifyResult, bundlePath, samplesPath string, stats attest.SampleLoadStats) error {
	out := verifyJSON{
		Valid:          res.Valid,
		Format:         res.Format,
		Bundle:         bundlePath,
		BundleDigest:   res.BundleDigest,
		IssuerKey:      res.IssuerKey,
		IssuerLabel:    res.IssuerLabel,
		IssuerTrust:    string(res.IssuerTrust),
		Sidecar:        samplesPath,
		SamplesAbsent:  res.SamplesAbsent,
		Workers:        res.Summary.Workers,
		WorkersOK:      res.Summary.WorkersOK,
		SamplesTotal:   res.Summary.SamplesTotal,
		ChecksRun:      res.Summary.ChecksRun,
		ChecksFailed:   res.Summary.ChecksFailed,
		ProofsVerified: res.Summary.ProofsVerified,
		NonCanonical:   stats.NonCanonicalLines,
		Warnings:       res.Warnings,
	}
	for _, e := range res.Errors {
		out.Errors = append(out.Errors, verifyJSONError{Worker: e.Worker, Check: e.Check, Detail: e.Detail, Index: e.Index})
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

func printVerifyHuman(res attest.VerifyResult, bundlePath, samplesPath string, stats attest.SampleLoadStats) {
	fmt.Printf("verify %s\n", shared.LogSafe(bundlePath))
	fmt.Printf("  format:        %s\n", res.Format)
	if res.BundleDigest != "" {
		fmt.Printf("  bundle digest: %s\n", res.BundleDigest)
	}
	if line := issuerSummaryLine(res); line != "" {
		fmt.Printf("  issuer:        %s\n", shared.LogSafe(line))
	}
	if res.SamplesAbsent {
		fmt.Printf("  sidecar:       (absent: signature and internal consistency only)\n")
	} else {
		fmt.Printf("  sidecar:       %s (%d records, %d workers)\n", samplesPath, res.Summary.SamplesTotal, res.Summary.Workers)
		if stats.NonCanonicalLines > 0 {
			fmt.Printf("  note:          %d sidecar lines are not in canonical form\n", stats.NonCanonicalLines)
		}
	}
	fmt.Println()

	for _, w := range res.Workers {
		mark := "ok"
		if len(w.Errors) > 0 {
			mark = "FAIL"
		}
		n := w.Samples
		if n < 0 {
			n = 0
		}
		fmt.Printf("  worker %-14s %-4s  %6d records  %5d proofs\n", w.ID, mark, n, w.ProofsVerified)
	}
	if len(res.Workers) > 0 {
		fmt.Println()
	}

	if res.Valid {
		fmt.Printf("PASS — bundle is valid. %d checks passed across %d workers (%d records, %d inclusion proofs verified).\n",
			res.Summary.ChecksRun, res.Summary.Workers, res.Summary.SamplesTotal, res.Summary.ProofsVerified)
	} else {
		fmt.Printf("FAIL — bundle is not valid. %d of %d checks failed.\n", res.Summary.ChecksFailed, res.Summary.ChecksRun)
		for _, line := range res.ErrorLines() {
			fmt.Printf("  - %s\n", shared.LogSafe(line))
		}
	}
	for _, w := range res.Warnings {
		fmt.Printf("  warning: %s\n", shared.LogSafe(w))
	}
}

// issuerSummaryLine renders the one line that answers "who signed this?".
// It is printed even on failure, because in a rejection report the claimed
// identity is part of the evidence.
func issuerSummaryLine(res attest.VerifyResult) string {
	if strings.TrimSpace(res.IssuerKey) == "" {
		return ""
	}
	fp := attest.FingerprintHex(res.IssuerKey)
	switch res.IssuerTrust {
	case attest.IssuerPinned:
		if res.IssuerLabel != "" {
			return fmt.Sprintf("%s (pinned) %s", res.IssuerLabel, fp)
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

// resolveAnchorPolicy reduces the two user-facing trust flags to the single
// requireAnchor value the verifiers take. F-02: --require-anchor is on by
// default, --allow-unpinned is the explicit opt-out. requireSet says whether
// --require-anchor was actually written on the command line (needed because
// the BoolVar default is already true).
//
// Rule: contradictory flags are an error, not a silent weaken. --allow-unpinned
// alone turns anchoring off; --allow-unpinned together with an explicit
// --require-anchor is refused. --require-anchor=false plus --allow-unpinned is
// consistent (both mean "allow unpinned") and is accepted. Both commands use
// this helper so certificate and verify cannot drift apart.
func resolveAnchorPolicy(requireAnchor, allowUnpinned, requireSet bool) (bool, error) {
	if allowUnpinned && requireSet && requireAnchor {
		return false, fmt.Errorf("--allow-unpinned conflicts with --require-anchor (on by default); " +
			"choose one: pin an issuer, or opt out explicitly with --allow-unpinned")
	}
	return requireAnchor && !allowUnpinned, nil
}

// loadVerifyTrustStore resolves the trust anchor for one verification run.
//
// Precedence, and why:
//
//  1. --trust-store, when given. An explicit path that does not load is an
//     error: silently proceeding without the anchor the operator asked for
//     would defeat the check.
//  2. $SIFT_HOME/trust.json, when it exists. Enrolling an issuer once should
//     not require repeating a flag on every later command; the file only exists
//     because an operator created it on purpose.
//  3. Nothing, when no store exists. Since F-02 this is a failure: the run only
//     proceeds in self-consistency mode when the operator explicitly passed
//     --allow-unpinned.
//
// A store that exists but does not parse always fails, whatever the flags say:
// a broken anchor is a different problem from an absent one, and quietly
// ignoring it is how a verifier ends up trusting nobody while claiming to check.
func loadVerifyTrustStore(path string, requireAnchor bool) (*attest.TrustStore, error) {
	if p := strings.TrimSpace(path); p != "" {
		return attest.LoadTrustStore(p)
	}

	def := defaultTrustStorePath()
	store, err := attest.LoadTrustStore(def)
	if err == nil {
		return store, nil
	}
	if _, statErr := os.Stat(def); statErr == nil {
		return nil, fmt.Errorf("trust store %s exists but could not be loaded: %w", def, err)
	}
	if requireAnchor {
		return nil, fmt.Errorf("INVALID — no trust anchor: --require-anchor (on by default since F-02) needs a trust store, but %s does not exist\n"+
			"Pin an issuer first (Sift trust add --key <issuer.pub>), pass --trust-store <path>, "+
			"or opt out explicitly with --allow-unpinned", def)
	}
	return nil, nil
}

func keygenUsage() {
	fmt.Fprint(os.Stderr, `Usage: Sift keygen --out <file>

Creates an Ed25519 coordinator keypair for Sift, written as PEM
(PKCS#8 private key + PKIX public key, mode 0600), and prints the public
key as lowercase hex.

Flags:
  --out string    path to write the keypair (required)
  --force         overwrite an existing key file

Example:
  Sift keygen --out /tmp/sift.key
`)
}

func verifyUsage() {
	fmt.Fprint(os.Stderr, `Usage: Sift verify <file> [--expect-key <hex>]
       Sift verify --bundle <bundle.json> [--samples <samples.jsonl>]

With one positional file, detects and verifies its format:
  ss-cert certificate JSON (v1..v6), printed certificate PDF, W3C
  Verifiable Credential, X.509 PEM attestation or hash-chained audit log
  (JSON lines). Prints a VALID / INVALID / TAMPERED summary with serial,
  grade, signer and compliance status. A bare bundle.json is routed to the
  evidence-pack verifier below.

Verifies a Sift (vpmp/v1) evidence pack. It replays every check from
scratch: the coordinator signature, each worker's commit signature, the
Merkle root recomputed from the raw records, the aggregates, the run-wide
percentiles and the confidence interval.

Exit status: 0 if the document is valid, 1 otherwise.

Flags:
  --bundle string                  path to bundle.json (evidence-pack mode)
  --samples string                 path to the sidecar samples.jsonl (optional)
  --json                           emit a machine-readable JSON report
  --expect-key string              pin the coordinator public key (hex) out of band
  --target-key string              pin the target witness key (hex); the witness is
                                   self-asserted and reported "unpinned" without it
  --trust-store string             issuer trust store (JSON file or key directory)
  --require-anchor                 require a trust anchor (DEFAULT since F-02)
  --allow-unpinned                 opt out: allow an unpinned signer
  --max-samples-per-worker int     per-worker record limit (0 = default)
  --max-samples int                whole-file record limit (0 = default)
  --proof-limit int                SHA-256 budget for proof verification
  --skip-ci                        skip confidence-interval recomputation

Issuer trust (changed by F-02, 2026-11-20):
  A bundle carries the key that signed it, so a valid signature alone proves
  only self-consistency: anyone can mint a keypair. Verification therefore
  requires a trust anchor BY DEFAULT. Precedence: --trust-store when given,
  otherwise $SIFT_HOME/trust.json when it exists. A signer outside that set, or
  a missing store, is INVALID (exit 1). --allow-unpinned is the explicit opt-out
  for the old self-consistency-only behaviour. Passing --allow-unpinned together
  with --require-anchor is a usage error; --require-anchor=false is the same
  opt-out as --allow-unpinned.

Examples:
  Sift trust add --key school.pub --label "School #12"
  Sift verify --bundle bundle.json --samples bundle.samples.jsonl
  Sift verify --bundle bundle.json --trust-store trust.json
  Sift verify --bundle bundle.json --json
  Sift verify --bundle bundle.json --allow-unpinned   # explicit legacy mode
`)
}
