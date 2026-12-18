package main

// cmd_issuer.go implements `sift issuer`:
//
//	init    start an issuer statement (the first key is active)
//	rotate  add a new key and retire the signing one
//	verify  validate a statement (or a chain) and check a certificate's key
//	show    print a statement's keys in human form
//
// A statement is a signed declaration of an issuer's key set. A verifier that
// pins it once follows later rotations without being told, while keys marked
// superseded or compromised are refused automatically.

import (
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
	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
	"github.com/asadbekabdulboqiyev/sift/internal/issuer"
	"github.com/asadbekabdulboqiyev/sift/internal/quorum"
	"github.com/asadbekabdulboqiyev/sift/internal/transparency"
)

func cmdIssuer() {
	args := os.Args[2:]
	if len(args) == 0 {
		printIssuerGuide()
		return
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "help", "-h", "--help":
		printIssuerGuide()
	case "init":
		issuerInit(rest)
	case "rotate":
		issuerRotate(rest)
	case "verify":
		issuerVerify(rest)
	case "show":
		issuerShow(rest)
	default:
		fmt.Fprintf(os.Stderr, "error: unknown issuer subcommand %q (use: init|rotate|verify|show)\n", sub)
		exitProcess(2)
	}
}

func printIssuerGuide() {
	fmt.Print(`sift issuer -- signed issuer identity and key rotation

  sift issuer init   --key <issuer.pem> --label "TechCorp" [--out issuer.json]
  sift issuer rotate --statement issuer.json --key <current.pem> --new-key <new.pem>
  sift issuer verify --statement issuer.json [--key <pinned hex>] [--cert cert.json]
  sift issuer show   --statement issuer.json

  --transparency        anchor the statement in the transparency log
  --witness             cosign the tree head with the local witness

  sift issuer rotate --compromise marks the signing key compromised, so it
  requires an approved quorum request (action issuer.revoke, resource <key hex>)
  whenever an officer registry is configured; see: sift quorum --help

The statement lists every signing key with a status (active, superseded,
compromised) and an optional validity window. Each statement chains to the
previous one and is signed by a key that was active in it, so a verifier that
pins the issuer once follows rotations automatically and never trusts a
compromised key again.
`)
}

// parseFlags parses flags that may appear before or after the first
// positional argument (Go's flag package stops at the first positional).
func parseFlags(fs *flag.FlagSet, args []string) []string {
	var positional []string
	rest := args
	for {
		if err := fs.Parse(rest); err != nil {
			if err == flag.ErrHelp {
				return nil
			}
			exitProcess(2)
		}
		if fs.NArg() == 0 {
			return positional
		}
		positional = append(positional, fs.Arg(0))
		rest = fs.Args()[1:]
	}
}

func writeStatement(path string, s issuer.Statement) {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		fatal(err)
	}
	if path != "" {
		if err := atomicWriteFile(path, data, 0o644); err != nil { // #nosec G306 G703 -- caller-selected output
			fatal(err)
		}
		fmt.Printf("Issuer statement written to %s\n", path)
	} else {
		fmt.Println(string(data))
	}
}

// anchorStatement appends the statement to the log and attaches a bundle.
func anchorStatement(s issuer.Statement, tr transparency.Config) issuer.Proof {
	p := issuer.Proof{Statement: s}
	idx, _, did, err := tr.Anchor("issuer", s.Issuer, s.Marshal())
	if err != nil {
		fatal(fmt.Errorf("anchor issuer statement: %w", err))
	}
	if did {
		if _, _, cerr := tr.Cosign(); cerr != nil {
			fmt.Fprintf(os.Stderr, "warning: witness refused to cosign: %v\n", cerr)
		}
		b, berr := tr.Bundle(idx)
		if berr != nil {
			fatal(fmt.Errorf("issuer bundle: %w", berr))
		}
		p.Bundle = &b
	}
	return p
}

func issuerInit(args []string) {
	fs := flag.NewFlagSet("issuer init", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		keyPath   string
		label     string
		out       string
		trEnabled bool
		trWitness bool
		asJSON    bool
	)
	fs.StringVar(&keyPath, "key", "", "issuer keypair PEM (required)")
	fs.StringVar(&label, "label", "Sift issuer", "issuer display label")
	fs.StringVar(&out, "out", "", "write the statement to this file (default: stdout)")
	fs.BoolVar(&trEnabled, "transparency", false, "anchor the statement in the transparency log")
	fs.BoolVar(&trWitness, "witness", false, "cosign the tree head with the local witness")
	fs.BoolVar(&asJSON, "json", false, "print the statement JSON even with --out")
	parseFlags(fs, args)
	if keyPath == "" {
		fatal(fmt.Errorf("issuer init: --key is required"))
	}
	kp, _, err := attest.LoadOrCreateKeypairPEM(keyPath)
	if err != nil {
		fatal(err)
	}
	s, err := issuer.Sign(kp, issuer.Statement{
		Issuer:   label,
		Sequence: 0,
		Keys:     []issuer.Key{{Key: hex.EncodeToString(kp.Public), Status: issuer.StatusActive}},
	})
	if err != nil {
		fatal(err)
	}
	if err := s.Validate(); err != nil {
		fatal(err)
	}
	if trEnabled || trWitness {
		tr := transparency.FromEnv()
		tr.Enabled, tr.Witness = tr.Enabled || trEnabled, tr.Witness || trWitness
		p := anchorStatement(s, tr)
		if p.Logged() {
			fmt.Fprintf(os.Stderr, "anchored in the transparency log (leaf %d)\n", p.Bundle.LeafIndex)
		}
	}
	if asJSON && out != "" {
		data, _ := json.MarshalIndent(s, "", "  ")
		fmt.Println(string(data))
		return
	}
	writeStatement(out, s)
}

func issuerRotate(args []string) {
	fs := flag.NewFlagSet("issuer rotate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		stmtPath   string
		keyPath    string
		newKeyPath string
		compromise bool
		out        string
		trEnabled  bool
		trWitness  bool
	)
	fs.StringVar(&stmtPath, "statement", "", "current issuer statement (required)")
	fs.StringVar(&keyPath, "key", "", "current keypair PEM that signs the rotation (required)")
	fs.StringVar(&newKeyPath, "new-key", "", "new keypair PEM to add as active (required)")
	fs.BoolVar(&compromise, "compromise", false, "mark the signing key compromised instead of superseded")
	fs.StringVar(&out, "out", "", "write the new statement here (default: overwrite --statement)")
	fs.BoolVar(&trEnabled, "transparency", false, "anchor the statement in the transparency log")
	fs.BoolVar(&trWitness, "witness", false, "cosign the tree head with the local witness")
	parseFlags(fs, args)
	if stmtPath == "" || keyPath == "" || newKeyPath == "" {
		fatal(fmt.Errorf("issuer rotate: --statement, --key and --new-key are required"))
	}
	history, err := readStatementChain(stmtPath)
	if err != nil {
		fatal(err)
	}
	if len(history) == 0 {
		fatal(fmt.Errorf("no statement in %s", stmtPath))
	}
	if err := issuer.VerifyChain(history); err != nil {
		fatal(fmt.Errorf("current statement chain is invalid: %w", err))
	}
	prev := history[len(history)-1]
	kp, _, err := attest.LoadOrCreateKeypairPEM(keyPath)
	if err != nil {
		fatal(err)
	}
	newKP, _, err := attest.LoadOrCreateKeypairPEM(newKeyPath)
	if err != nil {
		fatal(err)
	}
	now := time.Now()
	signerKey := hex.EncodeToString(kp.Public)
	if compromise {
		requireQuorum(quorum.ActionIssuerRevoke, signerKey)
	}
	if !prev.KeyUsableAt(signerKey, now) {
		fatal(fmt.Errorf("the signing key is not active in the current statement"))
	}
	newKey := hex.EncodeToString(newKP.Public)
	if _, exists := prev.Status(newKey); exists {
		fatal(fmt.Errorf("the new key is already listed in the current statement"))
	}

	keys := make([]issuer.Key, 0, len(prev.Keys)+1)
	for _, k := range prev.Keys {
		if k.Key == signerKey {
			if compromise {
				k.Status = issuer.StatusCompromised
			} else {
				k.Status = issuer.StatusSuperseded
			}
		}
		keys = append(keys, k)
	}
	keys = append(keys, issuer.Key{Key: newKey, Status: issuer.StatusActive})

	s, err := issuer.Sign(kp, issuer.Statement{
		Issuer:       prev.Issuer,
		Sequence:     prev.Sequence + 1,
		PreviousHash: prev.Digest(),
		Keys:         keys,
	})
	if err != nil {
		fatal(err)
	}
	if err := issuer.VerifyChain(append(append([]issuer.Statement(nil), history...), s)); err != nil {
		fatal(fmt.Errorf("rotation is not a valid extension: %w", err))
	}
	if trEnabled || trWitness {
		tr := transparency.FromEnv()
		tr.Enabled, tr.Witness = tr.Enabled || trEnabled, tr.Witness || trWitness
		p := anchorStatement(s, tr)
		if p.Logged() {
			fmt.Fprintf(os.Stderr, "anchored in the transparency log (leaf %d)\n", p.Bundle.LeafIndex)
		}
	}
	target := out
	if target == "" {
		target = stmtPath
	}
	// The rotated file is the whole chain, so it stays verifiable on its own.
	extended := append(append([]issuer.Statement(nil), history...), s)
	chainData, merr := json.MarshalIndent(extended, "", "  ")
	if merr != nil {
		fatal(merr)
	}
	if err := atomicWriteFile(target, chainData, 0o644); err != nil { // #nosec G306 G703 -- caller-selected output
		fatal(err)
	}
	fmt.Printf("Issuer chain written to %s\n", target)
	fmt.Printf("Rotated: sequence %d, %s is now active, %s is %s\n",
		s.Sequence, firstN(newKey, 16), firstN(signerKey, 16), map[bool]string{true: "compromised", false: "superseded"}[compromise])
}

func issuerVerify(args []string) {
	fs := flag.NewFlagSet("issuer verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		stmtPath  string
		chainPath string
		pinnedKey string
		certPath  string
		asJSON    bool
	)
	fs.StringVar(&stmtPath, "statement", "", "issuer statement to verify (required)")
	fs.StringVar(&chainPath, "chain", "", "earlier statements to check the history against (JSON array or one statement)")
	fs.StringVar(&pinnedKey, "key", "", "pin the issuer key (hex or PEM) the first statement must name")
	fs.StringVar(&certPath, "cert", "", "also check this certificate's signer key is active")
	fs.BoolVar(&asJSON, "json", false, "machine-readable verdict")
	parseFlags(fs, args)
	if stmtPath == "" {
		fatal(fmt.Errorf("issuer verify: --statement is required"))
	}
	incoming, err := readStatementChain(stmtPath)
	if err != nil {
		fatal(err)
	}
	if len(incoming) == 0 {
		fatal(fmt.Errorf("no statement in %s", stmtPath))
	}
	stmt := incoming[len(incoming)-1]
	chain := incoming
	if chainPath != "" {
		earlier, err := readStatementChain(chainPath)
		if err != nil {
			fatal(err)
		}
		chain = append(append([]issuer.Statement(nil), earlier...), incoming...)
	}

	out := map[string]any{"valid": false, "statement": stmtPath, "issuer": stmt.Issuer, "sequence": stmt.Sequence}
	fail := func(msg string) {
		out["error"] = msg
		if asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(out)
			exitProcess(1)
		}
		fmt.Fprintln(os.Stderr, "INVALID —", msg)
		exitProcess(1)
	}

	var pinnedHex string
	if pinnedKey != "" {
		pub, err := loadPublicKey(pinnedKey)
		if err != nil {
			fail(err.Error())
		}
		pinnedHex = hex.EncodeToString(pub)
	}
	if err := issuer.VerifyChain(chain); err != nil {
		fail(err.Error())
	}
	if !issuer.Trusted(chain, "", pinnedHex) {
		fail("the chain does not start with the pinned key")
	}
	out["valid"] = true
	out["chain_length"] = len(chain)

	if certPath != "" {
		raw, err := os.ReadFile(filepath.Clean(certPath)) // #nosec G304 -- operator-selected certificate
		if err != nil {
			fail(err.Error())
		}
		var cert certificate.Certificate
		if err := json.Unmarshal(raw, &cert); err != nil {
			fail("parse certificate: " + err.Error())
		}
		at := time.Now()
		if cert.SignedAt != "" {
			if t, err := time.Parse(time.RFC3339, cert.SignedAt); err == nil {
				at = t
			}
		}
		usable := issuer.KeyUsable(chain, cert.PublicKey, at)
		out["certificate_key_active"] = usable
		if !usable {
			fail(fmt.Sprintf("certificate signer %s is not active in the issuer statement", firstN(cert.PublicKey, 16)))
		}
	}

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return
	}
	fmt.Printf("VALID — issuer statement %s (sequence %d, %d keys)\n", stmt.Issuer, stmt.Sequence, len(stmt.Keys))
	for _, k := range chain[len(chain)-1].Keys {
		fmt.Printf("  %-12s %s… %s\n", k.Status, firstN(k.Key, 16), windowLine(k))
	}
}

func windowLine(k issuer.Key) string {
	if k.NotBefore == "" && k.NotAfter == "" {
		return ""
	}
	return "[" + k.NotBefore + ", " + k.NotAfter + "]"
}

func issuerShow(args []string) {
	fs := flag.NewFlagSet("issuer show", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	stmtPath := fs.String("statement", "", "issuer statement to show")
	parseFlags(fs, args)
	if *stmtPath == "" {
		fatal(fmt.Errorf("issuer show: --statement is required"))
	}
	chain, err := readStatementChain(*stmtPath)
	if err != nil {
		fatal(err)
	}
	if len(chain) == 0 {
		fatal(fmt.Errorf("no statement in %s", *stmtPath))
	}
	s := chain[len(chain)-1]
	fmt.Printf("Issuer:   %s\nSequence: %d\nDigest:   %s\nIssued:   %s\nSigner:   %s…\n\n",
		s.Issuer, s.Sequence, s.Digest(), s.IssuedAt, firstN(s.SignerKey, 16))
	for _, k := range s.Keys {
		fmt.Printf("  %-12s %s %s\n", k.Status, k.Key, windowLine(k))
	}
	if s.Sequence > 0 {
		fmt.Printf("\nPrevious: %s\n", s.PreviousHash)
	}
}

// readStatementChain accepts a JSON array of statements, a single statement,
// or a JSONL file of statements.
func readStatementChain(path string) ([]issuer.Statement, error) {
	data, err := os.ReadFile(filepath.Clean(path)) // #nosec G304 -- operator-selected chain
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(string(data))
	// A single (possibly indented) statement is the common case.
	if single, err := issuer.Parse([]byte(trimmed)); err == nil {
		return []issuer.Statement{single}, nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var out []issuer.Statement
		if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
			return nil, fmt.Errorf("parse statement chain: %w", err)
		}
		return out, nil
	}
	var out []issuer.Statement
	for _, line := range strings.Split(trimmed, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		s, err := issuer.Parse([]byte(line))
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}
