package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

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

	args := os.Args[2:]
	sub := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		usageTranslog()
		os.Exit(2)
	}
	if sub == "" || sub == "help" || sub == "-h" || sub == "--help" {
		usageTranslog()
		return
	}

	die := func(err error) {
		fmt.Fprintln(os.Stderr, "translog:", err)
		os.Exit(1)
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
			os.Exit(1)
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
			os.Exit(1)
		}
		fmt.Println("PASS  consistency proof verifies")

	default:
		usageTranslog()
		os.Exit(2)
	}
}

func usageTranslog() {
	fmt.Fprint(os.Stderr, `usage: sift translog <append|sth|prove|verify|consistency|verify-consistency|entries> [flags]

  append                      add an entry (--data, --file or stdin)
  sth                         print the signed tree head
  prove     --index N         print an inclusion proof
  verify    --proof F         verify an inclusion proof
  consistency --old-size N    print a consistency proof
  verify-consistency --proof F verify a consistency proof
  entries                     print the number of entries

  --dir PATH                  log directory (default $SIFT_HOME or ~/.Sift)
`)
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
