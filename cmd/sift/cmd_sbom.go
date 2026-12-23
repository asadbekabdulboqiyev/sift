package main

// cmd_sbom.go - `Sift sbom`: a deterministic CycloneDX 1.5 SBOM for a Go
// project, optionally sealed with a hybrid post-quantum attestation.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/crypto/pqc"
	"github.com/asadbekabdulboqiyev/sift/internal/sbom"
)

func cmdSBOM() {
	fs := flag.NewFlagSet("sbom", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		root       string
		out        string
		withPQC    bool
		verifyPath string
		attestPath string
	)
	fs.StringVar(&root, "path", ".", "project root containing go.mod and go.sum")
	fs.StringVar(&out, "out", "sbom.cdx.json", "output CycloneDX 1.5 SBOM")
	fs.BoolVar(&withPQC, "pqc", false, "also seal the SBOM digest with a hybrid post-quantum signature and write <out>.attestation.json")
	fs.StringVar(&verifyPath, "verify", "", "verify an existing SBOM against an attestation instead of generating")
	fs.StringVar(&attestPath, "attestation", "", "attestation file for --verify")

	if err := fs.Parse(os.Args[2:]); err != nil {
		if err == flag.ErrHelp {
			sbomUsage()
			return
		}
		fatal(fmt.Errorf("sbom: %w", err))
	}

	if verifyPath != "" {
		if attestPath == "" {
			fatal(fmt.Errorf("sbom: --verify needs --attestation <file>"))
		}
		if err := verifySBOMAttestation(verifyPath, attestPath); err != nil {
			fatal(fmt.Errorf("sbom: %w", err))
		}
		fmt.Printf("VALID: %s matches %s\n", verifyPath, attestPath)
		return
	}

	bom, err := sbom.Generate(root, time.Now())
	if err != nil {
		fatal(fmt.Errorf("sbom: %w", err))
	}
	raw, err := json.MarshalIndent(bom, "", "  ")
	if err != nil {
		fatal(fmt.Errorf("sbom: encode: %w", err))
	}
	// #nosec G306 -- the SBOM is a public document meant to be shared.
	if err := os.WriteFile(out, append(raw, '\n'), 0o644); err != nil {
		fatal(fmt.Errorf("sbom: write %s: %w", out, err))
	}
	fmt.Printf("CycloneDX 1.5 SBOM written: %s\n", out)
	fmt.Printf("  module:     %s\n  components: %d\n", bom.Metadata.Component.Name, len(bom.Components))

	if !withPQC {
		return
	}
	keys, err := pqc.GenerateKeySet(rand.Reader)
	if err != nil {
		fatal(fmt.Errorf("sbom: generate PQC key set: %w", err))
	}
	defer keys.Destroy()
	att, err := sbom.Seal(bom, keys, time.Now())
	if err != nil {
		fatal(fmt.Errorf("sbom: seal: %w", err))
	}
	if err := sbom.VerifyAttestation(bom, att, keys.Public()); err != nil {
		fatal(fmt.Errorf("sbom: produced attestation does not verify: %w", err))
	}
	attRaw, err := json.MarshalIndent(att, "", "  ")
	if err != nil {
		fatal(fmt.Errorf("sbom: encode attestation: %w", err))
	}
	attOut := out + ".attestation.json"
	if err := os.WriteFile(attOut, append(attRaw, '\n'), 0o644); err != nil { // #nosec G306 -- public attestation
		fatal(fmt.Errorf("sbom: write %s: %w", attOut, err))
	}
	pubRaw, _ := keys.Public().MarshalBinary()
	fmt.Printf("PQC attestation written: %s\n", attOut)
	fmt.Printf("  signature:  hybrid Ed25519 + ML-DSA-65 + SLH-DSA\n  key id:     %s\n", attest.ShortKeyID(pubRaw))
	fmt.Printf("  verify:     Sift sbom --verify %s --attestation %s\n", out, attOut)
}

// verifySBOMAttestation recomputes the digest and checks the hybrid signature.
func verifySBOMAttestation(sbomPath, attestPath string) error {
	raw, err := os.ReadFile(filepath.Clean(sbomPath)) // #nosec G304 -- operator-selected input file
	if err != nil {
		return err
	}
	var bom sbom.BOM
	if err := json.Unmarshal(raw, &bom); err != nil {
		return fmt.Errorf("%s is not a CycloneDX SBOM: %w", sbomPath, err)
	}
	attRaw, err := os.ReadFile(filepath.Clean(attestPath)) // #nosec G304 -- operator-selected input file
	if err != nil {
		return err
	}
	var att sbom.Attestation
	if err := json.Unmarshal(attRaw, &att); err != nil {
		return fmt.Errorf("%s is not an SBOM attestation: %w", attestPath, err)
	}
	pubRaw, err := hex.DecodeString(att.PublicKey)
	if err != nil {
		return fmt.Errorf("attestation public key is not hex: %w", err)
	}
	var pub pqc.PublicKey
	if err := pub.UnmarshalBinary(pubRaw); err != nil {
		return err
	}
	return sbom.VerifyAttestation(&bom, &att, &pub)
}

func sbomUsage() {
	fmt.Fprint(os.Stderr, `usage: Sift sbom [--path <dir>] [--out <file>] [--pqc]
       Sift sbom --verify <sbom.json> --attestation <attestation.json>

Generates a deterministic CycloneDX 1.5 SBOM from go.mod and go.sum, fully
offline. With --pqc the SBOM digest is also sealed with a hybrid
post-quantum signature (Ed25519 + ML-DSA-65 + SLH-DSA).

  --path <dir>        project root containing go.mod and go.sum (default .)
  --out <file>        output SBOM (default sbom.cdx.json)
  --pqc               write <out>.attestation.json next to the SBOM
  --verify <file>     verify an existing SBOM against --attestation
  --attestation <f>   attestation file for --verify
`)
}
