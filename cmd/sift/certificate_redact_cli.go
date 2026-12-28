package main

// certificate_redact_cli.go - `Sift certificate redact` and the verification
// half of ss-cert/v7 selective-disclosure proofs.
//
// Redact builds a salted Merkle tree over the claims extracted from a report,
// signs the root, and writes a public bundle that discloses only the selected
// claim categories. Verify checks such a bundle offline: field shapes, the
// Ed25519 signature and every inclusion proof. The crypto lives in
// internal/attest (v7.go); this file is the CLI and the report adapter.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
)

// redactedReport is the superset of the report shapes claims are read from: a
// direct claim list, an ss-cert certificate (assessment + institutional) or a
// pentest/templates report (top-level findings and compliance).
type redactedReport struct {
	Claims        []attest.Claim                 `json:"claims"`
	Assessment    *certificate.Assessment        `json:"assessment"`
	Institutional *certificate.Institutional     `json:"institutional"`
	Findings      []map[string]any               `json:"findings"`
	Compliance    []certificate.ComplianceResult `json:"compliance"`
	Capacity      *certificate.Capacity          `json:"capacity"`
	Grade         string                         `json:"grade"`
	RiskScore     *int                           `json:"risk_score"`
	Target        string                         `json:"target"`
}

func cmdCertificateRedact() {
	var (
		in        string
		out       string
		disclose  string
		keyPath   string
		issuer    string
		createdAt string
		pqcSeal   bool
		zkRedact  string
	)
	fs := flag.NewFlagSet("certificate redact", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	fs.StringVar(&in, "in", "", "report, certificate or claims JSON to redact (required)")
	fs.StringVar(&out, "out", "redacted-proof.json", "output ss-cert/v7 proof bundle")
	fs.StringVar(&disclose, "disclose", "grade", "claims to disclose: comma-separated names or categories (grade, sla, compliance, finding, all)")
	fs.StringVar(&keyPath, "key", "", "Ed25519 keypair PEM that signs the proof (default: the persistent certificate key)")
	fs.StringVar(&issuer, "issuer", "Sift assessment", "issuer name recorded in the signed header")
	fs.StringVar(&createdAt, "created-at", "", "signed timestamp (RFC 3339); default: now")
	sealedV7SummaryFlags(fs, &pqcSeal, &zkRedact)
	if err := fs.Parse(os.Args[3:]); err != nil {
		if err == flag.ErrHelp {
			printRedactGuide()
			return
		}
		fatal(fmt.Errorf("certificate redact: %w", err))
	}
	if in == "" {
		printRedactGuide()
		fatal(fmt.Errorf("certificate redact: --in is required"))
	}

	raw, err := os.ReadFile(filepath.Clean(in)) // #nosec G304 -- path is an operator-selected input file
	if err != nil {
		fatal(fmt.Errorf("certificate redact: read %s: %w", in, err))
	}
	claims, err := claimsFromReport(raw)
	if err != nil {
		fatal(fmt.Errorf("certificate redact: %w", err))
	}

	if keyPath == "" {
		keyPath = defaultCertificateKeyPath()
	}
	kp, _, err := attest.LoadOrCreateKeypairPEM(keyPath)
	if err != nil {
		fatal(fmt.Errorf("certificate redact: load signing key: %w", err))
	}

	var patterns []string
	for _, p := range strings.Split(disclose, ",") {
		if p = strings.TrimSpace(p); p != "" {
			patterns = append(patterns, p)
		}
	}
	bundle, err := attest.BuildRedacted(claims, patterns, kp, attest.RedactedOptions{
		Issuer:    issuer,
		CreatedAt: createdAt,
	})
	if err != nil {
		fatal(fmt.Errorf("certificate redact: %w", err))
	}
	if err := attest.VerifyRedacted(bundle); err != nil {
		// Never write a bundle that does not verify: the producer is the first
		// verifier.
		fatal(fmt.Errorf("certificate redact: produced bundle does not verify: %w", err))
	}

	// --pqc / --zk-redact wrap the verified bundle in the sealed envelope
	// instead of writing the plain v7 proof.
	if pqcSeal || strings.TrimSpace(zkRedact) != "" {
		env, err := buildSealedV7(bundle, claims, pqcSeal, zkRedact)
		if err != nil {
			fatal(fmt.Errorf("certificate redact: %w", err))
		}
		if err := writeSealedV7(out, env); err != nil {
			fatal(fmt.Errorf("certificate redact: write %s: %w", out, err))
		}
		fmt.Printf("%s sealed proof written: %s\n", env.Format, out)
		fmt.Printf("  grade: %s\n  disclosed: %d of %d claims\n  root: %s\n", bundle.Grade, len(bundle.Disclosed), bundle.LeafCount, bundle.Root)
		if env.PQC != nil {
			pubRaw, _ := hex.DecodeString(env.PQC.PublicKey)
			fmt.Printf("  pqc: hybrid Ed25519+ML-DSA-65+SLH-DSA, key %s\n", attest.ShortKeyID(pubRaw))
		}
		if env.ZK != nil {
			fmt.Printf("  zk: %d claim(s) proven without disclosure\n", len(env.ZK.Proof.Statement.Claims))
		}
		fmt.Printf("  verify offline: Sift certificate %s --allow-unpinned\n", out)
		return
	}

	encoded, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		fatal(fmt.Errorf("certificate redact: encode bundle: %w", err))
	}
	// #nosec G306 -- the proof is a public document meant to be shared.
	if err := os.WriteFile(out, append(encoded, '\n'), 0o644); err != nil {
		fatal(fmt.Errorf("certificate redact: write %s: %w", out, err))
	}
	fmt.Printf("ss-cert/v7 redacted proof written: %s\n", out)
	fmt.Printf("  grade: %s\n  disclosed: %d of %d claims\n  root: %s\n", bundle.Grade, len(bundle.Disclosed), bundle.LeafCount, bundle.Root)
	fmt.Printf("  verify offline: Sift certificate %s --allow-unpinned\n", out)
}

func printRedactGuide() {
	fmt.Fprintln(os.Stderr, `Usage: Sift certificate redact --in <report.json> --disclose grade,sla,compliance --out <proof.json>
                            [--pqc] [--zk-redact name=op:bound,...]

Builds an ss-cert/v7 selective-disclosure proof: a salted Merkle tree over the
report's claims, signed with Ed25519. Only the disclosed claims travel in the
bundle; everything else stays committed but blinded.

  Sift certificate redact --in cert.json --disclose grade,sla --out proof.json
  Sift certificate proof.json --allow-unpinned     # verify it offline

  --pqc            also seal the proof with a hybrid post-quantum signature
                   (Ed25519 + ML-DSA-65 + SLH-DSA): ss-cert/v7-pqc
  --zk-redact      attach a redacted ZK-audit proof over numeric claims, e.g.
                   risk_score=lt:40,sla:critical=le:0: the verifier learns the
                   bound held, never the value (ss-cert/v7-zk)

Input: a certificate JSON, a pentest/templates report, or a claims document
({"claims":[{"name":"...","value":"..."}]}). The grade claim is always
disclosed; --disclose selects further names or categories.`)
}

// claimsFromReport extracts the leaves a v7 proof commits to. It is
// deliberately lossy in one direction: it never copies endpoint URLs or stack
// traces into a *disclosed* claim by default, and every claim it does copy is
// blinded unless its category is selected at disclosure time.
func claimsFromReport(raw []byte) ([]attest.Claim, error) {
	var doc redactedReport
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse report: %w", err)
	}

	seen := map[string]bool{}
	grades := map[string]bool{}
	var claims []attest.Claim
	add := func(name, value string) {
		name = sanitizeClaimPart(name)
		value = sanitizeClaimPart(value)
		if name == "" || value == "" {
			return
		}
		if name == attest.GradeClaim {
			grades[value] = true
		}
		key := name + "\x00" + value
		if seen[key] {
			return
		}
		seen[key] = true
		claims = append(claims, attest.Claim{Name: name, Value: value})
	}

	for _, c := range doc.Claims {
		add(c.Name, c.Value)
	}

	if a := doc.Assessment; a != nil {
		add("grade", a.Grade)
		add("verdict", a.Verdict)
		add("risk_score", strconv.Itoa(a.RiskScore))
		add("target", a.Target)
		add("sla:critical", strconv.Itoa(a.Counts.Critical))
		add("sla:high", strconv.Itoa(a.Counts.High))
		add("sla:medium", strconv.Itoa(a.Counts.Medium))
		add("sla:low", strconv.Itoa(a.Counts.Low))
		add("sla:info", strconv.Itoa(a.Counts.Info))
		add("sla:owasp_pass", strconv.Itoa(a.OWASPPass))
		for _, f := range a.Findings {
			add("finding:"+strings.ToLower(nonEmpty(f.Severity, "unknown"))+":"+nonEmpty(f.ID, f.CWE, f.Category, "unnamed"),
				nonEmpty(f.Title, f.CWE, f.Category, f.ID))
		}
		for _, cr := range a.Compliance {
			add("compliance:"+nonEmpty(cr.Framework, "framework")+":"+nonEmpty(cr.ID, cr.Title, "control"), cr.Status)
		}
		if capacity := a.Capacity; capacity != nil && capacity.Measured {
			add("sla:max_safe_rps", trimFloat(capacity.MaxSafeRPS))
			add("sla:crash_rps", trimFloat(capacity.CrashRPS))
		}
	}

	if inst := doc.Institutional; inst != nil {
		add("grade", inst.AssuranceGrade)
		add("mode", inst.Mode)
		add("target", inst.SubjectURI)
		add("evidence:merkle_root", inst.MerkleRoot)
		add("validity:not_before", inst.NotBefore)
		add("validity:not_after", inst.NotAfter)
		for _, ctl := range inst.ComplianceMatrix {
			add("compliance:"+nonEmpty(ctl.Framework, "framework")+":"+nonEmpty(ctl.ID, ctl.Title, "control"), ctl.Status)
		}
		for _, so := range inst.QuorumSignoffs {
			add("signoff:"+nonEmpty(so.Officer, "officer"), so.KeyID)
		}
	}

	// Generic report fields (a pentest JSON that is not wrapped in an
	// assessment).
	add("grade", doc.Grade)
	if doc.RiskScore != nil {
		add("risk_score", strconv.Itoa(*doc.RiskScore))
	}
	add("target", doc.Target)
	if doc.Capacity != nil && doc.Capacity.Measured {
		add("sla:max_safe_rps", trimFloat(doc.Capacity.MaxSafeRPS))
		add("sla:crash_rps", trimFloat(doc.Capacity.CrashRPS))
	}
	for _, f := range doc.Findings {
		sev := strings.ToLower(nonEmpty(str(f["severity"]), "unknown"))
		id := nonEmpty(str(f["id"]), str(f["cwe"]), str(f["category"]), "unnamed")
		add("finding:"+sev+":"+id, nonEmpty(str(f["title"]), str(f["name"]), str(f["cwe"]), id))
	}
	for _, cr := range doc.Compliance {
		add("compliance:"+nonEmpty(cr.Framework, "framework")+":"+nonEmpty(cr.ID, cr.Title, "control"), cr.Status)
	}

	if len(claims) == 0 {
		return nil, fmt.Errorf("no claims found in the input: expected a certificate, a report with findings/compliance, or a claims document")
	}
	if len(grades) == 0 {
		return nil, fmt.Errorf("no grade found in the input (needed for the always-disclosed grade claim)")
	}
	if len(grades) > 1 {
		vals := make([]string, 0, len(grades))
		for g := range grades {
			vals = append(vals, g)
		}
		return nil, fmt.Errorf("ambiguous grade: the input carries %s", strings.Join(vals, ", "))
	}
	return claims, nil
}

// sanitizeClaimPart keeps a claim component inside the format: valid UTF-8,
// no NUL (the leaf separator) and bounded length. It never silently drops a
// claim: an all-control-character value becomes empty and the caller skips it.
func sanitizeClaimPart(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = strings.ReplaceAll(s, "\x00", " ")
	s = strings.TrimSpace(s)
	const max = 4096
	if len(s) > max {
		s = strings.ToValidUTF8(s[:max], "")
		s = strings.TrimSpace(s)
	}
	return s
}

func nonEmpty(vals ...string) string {
	for _, v := range vals {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}

func str(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case nil:
		return ""
	default:
		return fmt.Sprint(x)
	}
}

// trimFloat renders a measured rate without a trailing ".000000" and without
// the platform-dependent formatting of %v.
func trimFloat(v float64) string {
	s := strconv.FormatFloat(v, 'f', 2, 64)
	s = strings.TrimRight(s, "0")
	return strings.TrimRight(s, ".")
}

// rejectNonIntegerNumbers walks raw JSON and rejects any number that is not an
// integer, matching the strict parsers of the Python and JavaScript verifiers:
// the v7 format has no floating-point field, so a float anywhere is a
// malformed document rather than a value to round.
func rejectNonIntegerNumbers(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var walk func() error
	walk = func() error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{':
				for dec.More() {
					if _, err := dec.Token(); err != nil { // member name
						return err
					}
					if err := walk(); err != nil {
						return err
					}
				}
				_, err = dec.Token() // closing brace
				return err
			case '[':
				for dec.More() {
					if err := walk(); err != nil {
						return err
					}
				}
				_, err = dec.Token() // closing bracket
				return err
			}
		case json.Number:
			if strings.ContainsAny(string(t), ".eE") {
				return fmt.Errorf("non-integer number %s", t)
			}
		}
		return nil
	}
	if err := walk(); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("trailing data after the JSON document")
	}
	return nil
}

// redactedVerifyJSON is the --json report of a v7 verification.
type redactedVerifyJSON struct {
	Path      string `json:"path"`
	Format    string `json:"format"`
	Valid     bool   `json:"valid"`
	Issuer    string `json:"issuer,omitempty"`
	Grade     string `json:"grade,omitempty"`
	Root      string `json:"root,omitempty"`
	LeafCount int    `json:"leaf_count,omitempty"`
	Disclosed int    `json:"disclosed,omitempty"`
	KeyID     string `json:"key_id,omitempty"`
	Anchored  bool   `json:"anchored"`
	TrustNote string `json:"trust_note,omitempty"`
	Error     string `json:"error,omitempty"`
}

// verifyRedactedFile verifies an ss-cert/v7 bundle offline and applies the
// same trust policy as certificate verification: a pinned signer is required
// by default, --allow-unpinned relaxes only the anchor requirement.
func verifyRedactedFile(path string, data []byte, quiet, asJSON bool, trustPath string, requireAnchor bool) {
	rep := redactedVerifyJSON{Path: path, Format: attest.RedactedFormat}
	fail := func(err error) {
		rep.Valid = false
		rep.Error = err.Error()
		if asJSON {
			out, _ := json.MarshalIndent(rep, "", "  ")
			fmt.Println(string(out))
			exitProcess(1)
			return
		}
		fmt.Fprintln(os.Stderr, "INVALID ss-cert/v7 proof —", err)
		exitProcess(1)
	}

	if err := rejectNonIntegerNumbers(data); err != nil {
		fail(fmt.Errorf("not an ss-cert/v7 bundle: %w", err))
		return
	}
	var b attest.RedactedBundle
	if err := json.Unmarshal(data, &b); err != nil {
		fail(fmt.Errorf("not an ss-cert/v7 bundle: %w", err))
		return
	}
	rep.Issuer, rep.Grade, rep.Root = b.Issuer, b.Grade, b.Root
	rep.LeafCount, rep.Disclosed, rep.KeyID = b.LeafCount, len(b.Disclosed), b.KeyID

	if err := attest.VerifyRedacted(&b); err != nil {
		fail(err)
		return
	}

	store, err := loadVerifyTrustStore(trustPath, requireAnchor)
	if err != nil {
		fail(err)
		return
	}
	if store != nil && store.Len() > 0 {
		if entry, ok := store.LookupAt(b.PublicKey, time.Now()); ok {
			rep.Anchored = true
			rep.TrustNote = "anchored: " + entry.Label
		} else if requireAnchor {
			fail(fmt.Errorf("signer %s is not in the trust store", b.KeyID))
			return
		} else {
			rep.TrustNote = "UNPINNED (--allow-unpinned)"
		}
	} else {
		rep.TrustNote = "UNPINNED (no trust store)"
	}
	rep.Valid = true

	if asJSON {
		out, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(out))
		return
	}
	if quiet {
		fmt.Println("VALID")
		return
	}
	fmt.Println("VALID ss-cert/v7 redacted proof")
	fmt.Printf("  issuer:    %s\n", b.Issuer)
	fmt.Printf("  grade:     %s\n", b.Grade)
	fmt.Printf("  disclosed: %d of %d claims\n", len(b.Disclosed), b.LeafCount)
	fmt.Printf("  root:      %s\n", b.Root)
	fmt.Printf("  signer:    %s (%s)\n", b.KeyID, rep.TrustNote)
}
