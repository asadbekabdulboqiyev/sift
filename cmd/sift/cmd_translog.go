package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/revocation"
	"github.com/asadbekabdulboqiyev/sift/internal/translog"
)

// cmdTranslog implements `sift translog`:
//
//	append             add an entry (from --data, --file or stdin)
//	sth                print the signed tree head
//	prove --index N    print an inclusion proof
//	verify --proof F   verify an inclusion proof
//	consistency --old-size N   print a consistency proof
//	verify-consistency --proof F   verify a consistency proof
//	entries            print the number of entries
func cmdTranslog() {
	fs := flag.NewFlagSet("translog", flag.ContinueOnError)
	dir := fs.String("dir", translog.DefaultDir(), "log directory")
	index := fs.Int64("index", -1, "leaf index (prove)")
	oldSize := fs.Int64("old-size", -1, "earlier tree size (consistency)")
	data := fs.String("data", "", "entry data to append")
	file := fs.String("file", "", "read entry data from this file (append)")
	proofFile := fs.String("proof", "", "proof JSON file (verify / verify-consistency)")
	kind := fs.String("kind", "artifact", "artifact kind for anchor (certificate, audit360, attest, ...)")
	id := fs.String("id", "", "artifact id for anchor (certificate id, report id, ...)")
	keyFile := fs.String("key", "", "pinned tree head public key for verify-anchor (hex or PEM); issuer key for revoke")
	reason := fs.String("reason", "", "revocation reason (revoke)")
	outFile := fs.String("out", "", "write JSON output to this file (revoke)")
	witnessDir := fs.String("witness-dir", filepath.Join(translog.DefaultDir(), "witness"), "witness key and state directory")
	cosigFile := fs.String("cosig", "", "cosignature JSON file (cosign-verify)")
	artifactFile := fs.String("artifact", "", "artifact file (bundle / verify-bundle)")
	bundleFile := fs.String("bundle", "", "bundle JSON file (verify-bundle)")
	witnessKeyFile := fs.String("witness-key", "", "pinned witness public key (hex or PEM) for verify-bundle")
	requireWitness := fs.Bool("require-witness", false, "verify-bundle fails unless a witness cosignature is present")
	witnessCosign := fs.Bool("witness-cosign", false, "attach a witness cosignature to the bundle")

	args := os.Args[2:]
	sub := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		usageTranslog()
		if err == flag.ErrHelp {
			// --help is a request, not a usage error.
			return
		}
		exitProcess(2)
	}
	if sub == "" || sub == "help" || sub == "-h" || sub == "--help" {
		usageTranslog()
		return
	}

	die := func(err error) {
		fmt.Fprintln(os.Stderr, "translog:", err)
		exitProcess(1)
	}
	printJSON := func(v any) {
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			die(err)
		}
		fmt.Println(string(b))
	}

	switch sub {
	case "append":
		payload, err := readTranslogPayload(*data, *file)
		if err != nil {
			die(err)
		}
		l, err := translog.Open(*dir)
		if err != nil {
			die(err)
		}
		idx, err := l.Append(payload)
		if err != nil {
			die(err)
		}
		head := l.TreeHead()
		fmt.Printf("appended index=%d size=%d root=%s\n", idx, head.TreeSize, head.RootHash)

	case "sth", "head":
		l, err := translog.Open(*dir)
		if err != nil {
			die(err)
		}
		printJSON(l.TreeHead())

	case "entries", "size":
		l, err := translog.Open(*dir)
		if err != nil {
			die(err)
		}
		fmt.Println(l.Size())

	case "prove":
		if *index < 0 {
			die(fmt.Errorf("--index is required"))
		}
		l, err := translog.Open(*dir)
		if err != nil {
			die(err)
		}
		p, err := l.InclusionProof(*index)
		if err != nil {
			die(err)
		}
		printJSON(p)

	case "verify":
		if *proofFile == "" {
			die(fmt.Errorf("--proof is required"))
		}
		var p translog.Proof
		readJSONFile(*proofFile, &p, die)
		ok := verifyInclusion(p)
		if !ok {
			fmt.Println("FAIL  inclusion proof does not verify")
			exitProcess(1)
		}
		fmt.Println("PASS  inclusion proof verifies")

	case "consistency":
		if *oldSize < 0 {
			die(fmt.Errorf("--old-size is required"))
		}
		l, err := translog.Open(*dir)
		if err != nil {
			die(err)
		}
		c, err := l.ConsistencyProof(*oldSize)
		if err != nil {
			die(err)
		}
		printJSON(c)

	case "verify-consistency":
		if *proofFile == "" {
			die(fmt.Errorf("--proof is required"))
		}
		var c translog.Consistency
		readJSONFile(*proofFile, &c, die)
		ok := verifyConsistency(c)
		if !ok {
			fmt.Println("FAIL  consistency proof does not verify")
			exitProcess(1)
		}
		fmt.Println("PASS  consistency proof verifies")

	case "anchor":
		payload, err := readTranslogPayload(*data, *file)
		if err != nil {
			die(err)
		}
		l, err := translog.Open(*dir)
		if err != nil {
			die(err)
		}
		idx, a, err := l.Anchor(*kind, *id, payload)
		if err != nil {
			die(err)
		}
		printJSON(map[string]any{"index": idx, "anchor": a})

	case "anchors":
		l, err := translog.Open(*dir)
		if err != nil {
			die(err)
		}
		printJSON(l.Anchors())

	case "witness":
		l, err := translog.Open(*dir)
		if err != nil {
			die(err)
		}
		w, err := translog.OpenWitness(*witnessDir)
		if err != nil {
			die(err)
		}
		head := l.TreeHead()
		var proof []translog.Hash
		if st, ok, err := w.State(); err != nil {
			die(err)
		} else if ok && head.TreeSize > st.TreeHead.TreeSize {
			c, err := l.ConsistencyProof(st.TreeHead.TreeSize)
			if err != nil {
				die(err)
			}
			var okProof bool
			proof, okProof = hashListFromHex(c.Proof)
			if !okProof {
				die(fmt.Errorf("bad consistency proof from the log"))
			}
		}
		cosig, err := w.Cosign(head, proof)
		if err != nil {
			die(err)
		}
		printJSON(cosig)
		fmt.Fprintf(os.Stderr, "cosigned size=%d root=%s\n", cosig.TreeSize, shortHex(cosig.RootHash))

	case "witness-state":
		w, err := translog.OpenWitness(*witnessDir)
		if err != nil {
			die(err)
		}
		st, ok, err := w.State()
		if err != nil {
			die(err)
		}
		if !ok {
			fmt.Println("no cosigned head yet")
			return
		}
		printJSON(st)

	case "cosign-verify":
		if *cosigFile == "" {
			die(fmt.Errorf("--cosig is required"))
		}
		var c translog.Cosignature
		readJSONFile(*cosigFile, &c, die)
		var verr error
		if *keyFile != "" {
			pub, err := loadPublicKey(*keyFile)
			if err != nil {
				die(err)
			}
			verr = translog.VerifyCosignatureWithKey(c, pub)
		} else {
			verr = translog.VerifyCosignature(c)
		}
		if verr != nil {
			fmt.Println("FAIL  " + verr.Error())
			exitProcess(1)
		}
		fmt.Fprintf(os.Stderr, "PASS  cosignature verifies (size %d)\n", c.TreeSize)

	case "verify-anchor":
		payload, err := readTranslogPayload(*data, *file)
		if err != nil {
			die(err)
		}
		l, err := translog.Open(*dir)
		if err != nil {
			die(err)
		}
		var pub ed25519.PublicKey
		if *keyFile != "" {
			pub, err = loadPublicKey(*keyFile)
			if err != nil {
				die(err)
			}
		}
		st, err := l.VerifyAnchor(payload, pub)
		if err != nil {
			die(err)
		}
		printJSON(st)
		switch {
		case !st.Anchored:
			fmt.Println("FAIL  artifact is not anchored in the log")
			exitProcess(1)
		case !st.Verified:
			fmt.Println("FAIL  anchor proof does not verify")
			exitProcess(1)
		}
		fmt.Fprintf(os.Stderr, "PASS  anchored at index %d (tree size %d)\n", st.Index, st.TreeHead.TreeSize)

	case "revoke":
		if *artifactFile == "" || *id == "" || *keyFile == "" {
			die(fmt.Errorf("--artifact, --id and --key are required"))
		}
		payload, err := os.ReadFile(filepath.Clean(*artifactFile)) // #nosec G304 -- operator-selected artifact
		if err != nil {
			die(err)
		}
		kp, _, err := attest.LoadOrCreateKeypairPEM(*keyFile)
		if err != nil {
			die(err)
		}
		stmt, err := revocation.Sign(kp, *kind, *id, payload, *reason, time.Now())
		if err != nil {
			die(err)
		}
		l, err := translog.Open(*dir)
		if err != nil {
			die(err)
		}
		idx, _, err := l.Anchor("revocation", *id, stmt.Marshal())
		if err != nil {
			die(err)
		}
		proof := revocation.Proof{Statement: stmt}
		head := l.TreeHead()
		var cosig *translog.Cosignature
		var proofPath []translog.Hash
		if *witnessCosign {
			w, err := translog.OpenWitness(*witnessDir)
			if err != nil {
				die(err)
			}
			if st, ok, err := w.State(); err != nil {
				die(err)
			} else if ok && head.TreeSize > st.TreeHead.TreeSize {
				c, err := l.ConsistencyProof(st.TreeHead.TreeSize)
				if err != nil {
					die(err)
				}
				var okProof bool
				proofPath, okProof = hashListFromHex(c.Proof)
				if !okProof {
					die(fmt.Errorf("bad consistency proof from the log"))
				}
			}
			c, err := w.Cosign(head, proofPath)
			if err != nil {
				die(err)
			}
			cosig = &c
		}
		b, err := l.Bundle(idx, &head, cosig)
		if err != nil {
			die(err)
		}
		proof.Bundle = &b
		data, err := json.MarshalIndent(proof, "", "  ")
		if err != nil {
			die(err)
		}
		if *outFile != "" {
			if err := os.WriteFile(*outFile, data, 0o644); err != nil { // #nosec G306 -- operator-selected output
				die(err)
			}
			fmt.Fprintf(os.Stderr, "revocation proof written to %s (leaf %d)\n", *outFile, idx)
		} else {
			fmt.Println(string(data))
		}

	case "bundle":
		if *artifactFile == "" {
			die(fmt.Errorf("--artifact is required"))
		}
		payload, err := os.ReadFile(filepath.Clean(*artifactFile)) // #nosec G304 -- operator-selected artifact
		if err != nil {
			die(err)
		}
		l, err := translog.Open(*dir)
		if err != nil {
			die(err)
		}
		idxs := l.FindAnchors(translog.ArtifactDigest(payload))
		if len(idxs) == 0 {
			die(fmt.Errorf("artifact is not anchored in this log"))
		}
		idx := idxs[len(idxs)-1] // newest anchor wins
		var head *translog.TreeHead
		var cosig *translog.Cosignature
		if *witnessCosign {
			w, err := translog.OpenWitness(*witnessDir)
			if err != nil {
				die(err)
			}
			h := l.TreeHead()
			var proof []translog.Hash
			if st, ok, err := w.State(); err != nil {
				die(err)
			} else if ok && h.TreeSize > st.TreeHead.TreeSize {
				c, err := l.ConsistencyProof(st.TreeHead.TreeSize)
				if err != nil {
					die(err)
				}
				var okProof bool
				proof, okProof = hashListFromHex(c.Proof)
				if !okProof {
					die(fmt.Errorf("bad consistency proof from the log"))
				}
			}
			c, err := w.Cosign(h, proof)
			if err != nil {
				die(err)
			}
			head, cosig = &h, &c
		}
		b, err := l.Bundle(idx, head, cosig)
		if err != nil {
			die(err)
		}
		printJSON(b)

	case "verify-bundle":
		if *bundleFile == "" || *artifactFile == "" {
			die(fmt.Errorf("--bundle and --artifact are required"))
		}
		payload, err := os.ReadFile(filepath.Clean(*artifactFile)) // #nosec G304 -- operator-selected artifact
		if err != nil {
			die(err)
		}
		var b translog.Bundle
		readJSONFile(*bundleFile, &b, die)
		var logKey ed25519.PublicKey
		if *keyFile != "" {
			logKey, err = loadPublicKey(*keyFile)
			if err != nil {
				die(err)
			}
		}
		var witnessKey ed25519.PublicKey
		if *witnessKeyFile != "" {
			witnessKey, err = loadPublicKey(*witnessKeyFile)
			if err != nil {
				die(err)
			}
		}
		if err := translog.VerifyBundle(b, payload, logKey, witnessKey, *requireWitness); err != nil {
			fmt.Println("FAIL  " + err.Error())
			exitProcess(1)
		}
		extra := ""
		if b.Witnessed() {
			extra = " · witness cosigned"
		}
		fmt.Fprintf(os.Stderr, "PASS  artifact is leaf %d of tree %d (inclusion verified%s)\n", b.LeafIndex, b.TreeHead.TreeSize, extra)

	default:
		usageTranslog()
		exitProcess(2)
	}
}

func usageTranslog() {
	fmt.Fprint(os.Stderr, `usage: sift translog <append|sth|prove|verify|consistency|verify-consistency|anchor|verify-anchor|anchors|witness|witness-state|cosign-verify|revoke|bundle|verify-bundle|entries> [flags]

  append                      add an entry (--data, --file or stdin)
  sth                         print the signed tree head
  prove     --index N         print an inclusion proof
  verify    --proof F         verify an inclusion proof
  consistency --old-size N    print a consistency proof
  verify-consistency --proof F verify a consistency proof
  anchor    --file F          anchor an artifact (--kind, --id) and print its index
  verify-anchor --file F      prove an artifact is anchored (--key to pin the log key)
  anchors                     list every anchored artifact
  witness                     cosign the current tree head (refuses forks/rollbacks)
  witness-state               print the last head this witness cosigned
  cosign-verify --cosig F     verify a witness cosignature (--key to pin the witness)
  revoke    --artifact F --id ID --key K   sign a revocation and anchor it
  bundle    --artifact F      export an offline proof that an artifact is logged
  verify-bundle --bundle F --artifact F   verify a proof with no log access
  entries                     print the number of entries

  --dir PATH                  log directory (default $SIFT_HOME or ~/.Sift)
  --witness-dir PATH          witness key/state directory (default <Sift home>/witness)
`)
}

// loadPublicKey reads an Ed25519 public key from hex text or a PEM file
// (PKIX public key or PKCS8 private key).
func loadPublicKey(path string) (ed25519.PublicKey, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- --key is explicit operator input
	if err != nil {
		return nil, err
	}
	if raw, err := hex.DecodeString(strings.TrimSpace(string(b))); err == nil && len(raw) == ed25519.PublicKeySize {
		return ed25519.PublicKey(raw), nil
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("key file %s is neither hex nor PEM", path)
	}
	if k, err := x509.ParsePKIXPublicKey(blk.Bytes); err == nil {
		if pub, ok := k.(ed25519.PublicKey); ok {
			return pub, nil
		}
	}
	if k, err := x509.ParsePKCS8PrivateKey(blk.Bytes); err == nil {
		if priv, ok := k.(ed25519.PrivateKey); ok {
			return priv.Public().(ed25519.PublicKey), nil
		}
	}
	return nil, fmt.Errorf("no Ed25519 key in %s", path)
}

func readTranslogPayload(data, file string) ([]byte, error) {
	switch {
	case data != "":
		return []byte(data), nil
	case file != "":
		return os.ReadFile(file) // #nosec G304 -- --file is explicit operator input
	default:
		b, err := io.ReadAll(os.Stdin)
		if err != nil {
			return nil, err
		}
		if len(b) == 0 {
			return nil, fmt.Errorf("no entry data: pass --data, --file or pipe stdin")
		}
		return b, nil
	}
}

func readJSONFile(path string, v any, die func(error)) {
	b, err := os.ReadFile(path) // #nosec G304 -- --proof is explicit operator input
	if err != nil {
		die(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		die(err)
	}
}

// shortHex abbreviates a hex digest for human-readable status lines.
func shortHex(s string) string {
	if len(s) <= 16 {
		return s
	}
	return s[:16] + "…"
}

func hashFromHex(s string) (translog.Hash, bool) {
	var h translog.Hash
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != translog.HashSize {
		return h, false
	}
	copy(h[:], b)
	return h, true
}

func hashListFromHex(in []string) ([]translog.Hash, bool) {
	out := make([]translog.Hash, 0, len(in))
	for _, s := range in {
		h, ok := hashFromHex(s)
		if !ok {
			return nil, false
		}
		out = append(out, h)
	}
	return out, true
}

func verifyInclusion(p translog.Proof) bool {
	leaf, ok := hashFromHex(p.LeafHash)
	if !ok {
		return false
	}
	root, ok := hashFromHex(p.RootHash)
	if !ok {
		return false
	}
	path, ok := hashListFromHex(p.AuditPath)
	if !ok {
		return false
	}
	return translog.VerifyInclusion(p.LeafIndex, p.TreeSize, leaf, path, root)
}

func verifyConsistency(c translog.Consistency) bool {
	first, ok := hashFromHex(c.FirstRoot)
	if !ok {
		return false
	}
	second, ok := hashFromHex(c.SecondRoot)
	if !ok {
		return false
	}
	proof, ok := hashListFromHex(c.Proof)
	if !ok {
		return false
	}
	return translog.VerifyConsistency(c.FirstSize, c.SecondSize, first, second, proof)
}
