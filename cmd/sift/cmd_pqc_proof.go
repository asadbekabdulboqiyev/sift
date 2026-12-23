package main

// cmd_pqc_proof.go - the shared CLI half of the ss-cert/v7-pqc and
// ss-cert/v7-zk layers: build the envelope around a verified v7 bundle,
// write it, and verify it offline.
//
// The crypto lives in internal/attest (v7ext.go), internal/crypto/pqc and
// internal/crypto/zkp. This file only parses flags, matches claim names and
// renders results.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/crypto/pqc"
	"github.com/asadbekabdulboqiyev/sift/internal/crypto/zkp"
)

// zkSpec is one parsed --zk-redact item: name=op:bound.
type zkSpec struct {
	name  string
	op    string
	bound *big.Int
}

// parseZKSpecs parses "name=op:bound[,name=op:bound...]" where op is lt, le
// or eq. Values are integers, like every claim the proof commits to.
func parseZKSpecs(spec string) ([]zkSpec, error) {
	var out []zkSpec
	for _, item := range strings.Split(spec, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		name, rest, ok := strings.Cut(item, "=")
		if !ok {
			return nil, fmt.Errorf("ZK claim %q: expected name=op:bound (op: lt, le, eq)", item)
		}
		op, boundStr, ok := strings.Cut(rest, ":")
		if !ok {
			return nil, fmt.Errorf("ZK claim %q: expected op:bound after the name", item)
		}
		switch op {
		case zkp.CompareLT, zkp.CompareLE, zkp.CompareEQ:
		default:
			return nil, fmt.Errorf("ZK claim %q: unknown comparator %q (use lt, le or eq)", item, op)
		}
		bound, ok := new(big.Int).SetString(strings.TrimSpace(boundStr), 10)
		if !ok || bound.Sign() < 0 {
			return nil, fmt.Errorf("ZK claim %q: bound %q is not a non-negative integer", item, boundStr)
		}
		if strings.TrimSpace(name) == "" {
			return nil, fmt.Errorf("ZK claim %q: empty name", item)
		}
		out = append(out, zkSpec{name: strings.TrimSpace(name), op: op, bound: bound})
	}
	if len(out) == 0 {
		return nil, errors.New("--zk-redact needs at least one claim")
	}
	return out, nil
}

// zkClaimsFromSpecs looks each name up in the report claims (the last value
// wins, matching the report adapter) and builds the secret side of the proof.
// Blindings are drawn below the P-256 group order.
func zkClaimsFromSpecs(specs []zkSpec, claims []attest.Claim, rnd io.Reader) ([]zkp.Claim, error) {
	values := map[string]string{}
	for _, c := range claims {
		values[c.Name] = c.Value
	}
	out := make([]zkp.Claim, 0, len(specs))
	for _, s := range specs {
		raw, ok := values[s.name]
		if !ok {
			return nil, fmt.Errorf("ZK claim %q: the input has no claim with that name", s.name)
		}
		v, ok := new(big.Int).SetString(strings.TrimSpace(raw), 10)
		if !ok || v.Sign() < 0 {
			return nil, fmt.Errorf("ZK claim %q: value %q is not a non-negative integer", s.name, raw)
		}
		blinding, err := rand.Int(rnd, zkpGroupOrderMinus1)
		if err != nil {
			return nil, err
		}
		out = append(out, zkp.Claim{
			Name:       s.name,
			Comparator: s.op,
			Bound:      new(big.Int).Set(s.bound),
			Value:      v,
			Blinding:   new(big.Int).Add(blinding, big.NewInt(1)),
		})
	}
	return out, nil
}

// zkpGroupOrderMinus1 is N-1 for P-256: a blinding in [1, N-1] is uniform.
var zkpGroupOrderMinus1 = func() *big.Int {
	n, _ := new(big.Int).SetString("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
	return new(big.Int).Sub(n, big.NewInt(1))
}()

// buildSealedV7 wraps an already verified bundle. At least one layer must be
// requested; the caller decides which.
func buildSealedV7(b *attest.RedactedBundle, claims []attest.Claim, withPQC bool, zkSpec string) (*attest.SealedV7, error) {
	if b == nil {
		return nil, errors.New("no v7 bundle to seal")
	}
	if !withPQC && strings.TrimSpace(zkSpec) == "" {
		return nil, errors.New("sealing needs --pqc and/or --zk-redact")
	}
	env := &attest.SealedV7{Format: attest.FormatFor(withPQC, strings.TrimSpace(zkSpec) != ""), Bundle: *b}

	if withPQC {
		keys, err := pqc.GenerateKeySet(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate PQC key set: %w", err)
		}
		defer keys.Destroy()
		seal, err := attest.SealV7(b, keys, time.Now())
		if err != nil {
			return nil, fmt.Errorf("PQC seal: %w", err)
		}
		env.PQC = seal
	}

	if strings.TrimSpace(zkSpec) != "" {
		specs, err := parseZKSpecs(zkSpec)
		if err != nil {
			return nil, err
		}
		zkClaims, err := zkClaimsFromSpecs(specs, claims, rand.Reader)
		if err != nil {
			return nil, err
		}
		proof, err := attest.BuildZK(b, zkClaims, rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("ZK proof: %w", err)
		}
		env.ZK = &attest.ZKAttestation{Proof: *proof}
	}

	// Never write a document that does not verify: the producer is the first
	// verifier.
	if err := env.Verify(); err != nil {
		return nil, fmt.Errorf("produced sealed proof does not verify: %w", err)
	}
	return env, nil
}

// writeSealedV7 writes the envelope as a public document.
func writeSealedV7(path string, env *attest.SealedV7) error {
	raw, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
	}
	// #nosec G306 -- the proof is a public document meant to be shared.
	return os.WriteFile(path, append(raw, '\n'), 0o644)
}

// sealedV7VerifyJSON is the --json report of a sealed v7 verification.
type sealedV7VerifyJSON struct {
	Path      string `json:"path"`
	Format    string `json:"format"`
	Valid     bool   `json:"valid"`
	Issuer    string `json:"issuer,omitempty"`
	Grade     string `json:"grade,omitempty"`
	Root      string `json:"root,omitempty"`
	LeafCount int    `json:"leaf_count,omitempty"`
	Disclosed int    `json:"disclosed,omitempty"`
	KeyID     string `json:"key_id,omitempty"`
	PQCKeyID  string `json:"pqc_key_id,omitempty"`
	PQCAlgs   string `json:"pqc_algorithms,omitempty"`
	ZKClaims  int    `json:"zk_claims,omitempty"`
	Anchored  bool   `json:"anchored"`
	TrustNote string `json:"trust_note,omitempty"`
	Error     string `json:"error,omitempty"`
}

// verifySealedV7File verifies an ss-cert/v7-pqc or ss-cert/v7-zk document
// offline and applies the same trust policy as plain v7 verification.
func verifySealedV7File(path string, data []byte, quiet, asJSON bool, trustPath string, requireAnchor bool) {
	rep := sealedV7VerifyJSON{Path: path}
	fail := func(err error) {
		rep.Valid = false
		rep.Error = err.Error()
		if asJSON {
			out, _ := json.MarshalIndent(rep, "", "  ")
			fmt.Println(string(out))
			exitProcess(1)
			return
		}
		fmt.Fprintln(os.Stderr, "INVALID sealed v7 proof —", err)
		exitProcess(1)
	}

	var env attest.SealedV7
	if err := json.Unmarshal(data, &env); err != nil {
		fail(fmt.Errorf("not a sealed v7 document: %w", err))
		return
	}
	rep.Format = env.Format
	rep.Issuer, rep.Grade, rep.Root = env.Bundle.Issuer, env.Bundle.Grade, env.Bundle.Root
	rep.LeafCount, rep.Disclosed, rep.KeyID = env.Bundle.LeafCount, len(env.Bundle.Disclosed), env.Bundle.KeyID
	if env.PQC != nil {
		pubRaw, err := hex.DecodeString(env.PQC.PublicKey)
		if err == nil {
			rep.PQCKeyID = attest.ShortKeyID(pubRaw)
		}
		rep.PQCAlgs = "Ed25519 + ML-DSA-65 + SLH-DSA"
	}
	if env.ZK != nil {
		rep.ZKClaims = len(env.ZK.Proof.Statement.Claims)
	}

	if err := env.Verify(); err != nil {
		fail(err)
		return
	}

	store, err := loadVerifyTrustStore(trustPath, requireAnchor)
	if err != nil {
		fail(err)
		return
	}
	if store != nil && store.Len() > 0 {
		if entry, ok := store.LookupAt(env.Bundle.PublicKey, time.Now()); ok {
			rep.Anchored = true
			rep.TrustNote = "anchored: " + entry.Label
		} else if requireAnchor {
			fail(fmt.Errorf("signer %s is not in the trust store", env.Bundle.KeyID))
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
	fmt.Printf("VALID %s proof\n", env.Format)
	fmt.Printf("  issuer:    %s\n", env.Bundle.Issuer)
	fmt.Printf("  grade:     %s\n", env.Bundle.Grade)
	fmt.Printf("  disclosed: %d of %d claims\n", len(env.Bundle.Disclosed), env.Bundle.LeafCount)
	fmt.Printf("  root:      %s\n", env.Bundle.Root)
	fmt.Printf("  signer:    %s (%s)\n", env.Bundle.KeyID, rep.TrustNote)
	if env.PQC != nil {
		fmt.Printf("  pqc:       hybrid Ed25519+ML-DSA-65+SLH-DSA, key %s, sealed %s\n", rep.PQCKeyID, env.PQC.SignedAt)
	}
	if env.ZK != nil {
		fmt.Printf("  zk:        %d redacted claim(s) proven against this root\n", rep.ZKClaims)
		for _, c := range env.ZK.Proof.Statement.Claims {
			fmt.Printf("             %-24s %-3s %s (committed)\n", c.Name, c.Comparator, c.Bound)
		}
	}
}

// sealedV7SummaryFlags registers the two flags shared by every producer.
func sealedV7SummaryFlags(fs *flag.FlagSet, withPQC *bool, zkSpec *string) {
	fs.BoolVar(withPQC, "pqc", false, "also seal the result with a hybrid post-quantum signature (Ed25519 + ML-DSA-65 + SLH-DSA) as ss-cert/v7-pqc")
	fs.StringVar(zkSpec, "zk-redact", "", "attach a redacted ZK-audit proof: name=op:bound[,name=op:bound...] over numeric claims (op: lt, le, eq)")
}
