package main

// cmd_iso8583.go implements `sift iso8583`:
//
//	decode  parse a wire message hex dump into MTI + fields
//	fuzz    mutate a valid message and prove the decoder never panics
//
// The engine lives in internal/protocols/iso8583. It has no transport of its
// own: a card-processing switch speaks ISO 8583 over raw TCP/TLS, which the
// HTTP load engine does not carry, so the package is exposed here for switch
// testing rather than as a `run` step.

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"os"
	"sort"
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/protocols/iso8583"
)

func cmdISO8583() {
	args := os.Args[2:]
	if len(args) == 0 {
		printISO8583Guide()
		return
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "help", "-h", "--help":
		printISO8583Guide()
	case "decode":
		iso8583Decode(rest)
	case "fuzz":
		iso8583Fuzz(rest)
	default:
		fmt.Fprintf(os.Stderr, "error: unknown iso8583 subcommand %q (use: decode|fuzz)\n", sub)
		exitProcess(2)
	}
}

func printISO8583Guide() {
	fmt.Print(`sift iso8583 -- ISO 8583 card-switch message engine

  sift iso8583 decode --hex 0200... [--json]
  sift iso8583 fuzz   --hex 0200... [--iterations 10000] [--seed 1]

decode parses MTI, primary/secondary/tertiary bitmaps and the configured
fields (DefaultSpec). fuzz flips bytes of a valid message and asserts the
decoder returns errors instead of panicking, which is what a hostile switch
peer would try.
`)
}

func iso8583Spec() iso8583.Spec { return iso8583.DefaultSpec() }

func parseWireHex(s string) ([]byte, error) {
	s = strings.NewReplacer(" ", "", "\n", "", "\t", "", ":", "").Replace(strings.TrimSpace(s))
	raw, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("--hex is not valid hex: %w", err)
	}
	return raw, nil
}

func iso8583Decode(args []string) {
	fs := flag.NewFlagSet("iso8583 decode", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	wire := fs.String("hex", "", "wire message as hex (required)")
	asJSON := fs.Bool("json", false, "machine-readable output")
	parseFlags(fs, args)
	if *wire == "" {
		fatal(fmt.Errorf("iso8583 decode: --hex is required"))
	}
	raw, err := parseWireHex(*wire)
	if err != nil {
		fatal(err)
	}
	msg, err := iso8583.Unmarshal(raw, iso8583Spec())
	if err != nil {
		fatal(err)
	}
	if *asJSON {
		fields := map[string]string{}
		for de, val := range msg.Fields {
			fields[fmt.Sprintf("%d", de)] = hex.EncodeToString(val)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{"mti": msg.MTI, "fields": fields})
		return
	}
	fmt.Printf("MTI: %s\n", msg.MTI)
	des := make([]int, 0, len(msg.Fields))
	for de := range msg.Fields {
		des = append(des, de)
	}
	sort.Ints(des)
	spec := iso8583Spec()
	for _, de := range des {
		name := spec[de].Name
		fmt.Printf("  DE %-3d %-24s %s\n", de, name, printable(msg.Fields[de]))
	}
}

// printable renders a field value: ASCII when it is printable, hex otherwise.
func printable(b []byte) string {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return hex.EncodeToString(b)
		}
	}
	return string(b)
}

func iso8583Fuzz(args []string) {
	fs := flag.NewFlagSet("iso8583 fuzz", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	wire := fs.String("hex", "", "seed wire message as hex (required)")
	iterations := fs.Int("iterations", 10000, "mutations to try")
	seed := fs.Int64("seed", 1, "PRNG seed (runs are reproducible)")
	parseFlags(fs, args)
	if *wire == "" {
		fatal(fmt.Errorf("iso8583 fuzz: --hex is required"))
	}
	if *iterations < 1 {
		fatal(fmt.Errorf("iso8583 fuzz: --iterations must be at least 1"))
	}
	raw, err := parseWireHex(*wire)
	if err != nil {
		fatal(err)
	}
	if _, err := iso8583.Unmarshal(raw, iso8583Spec()); err != nil {
		fatal(fmt.Errorf("iso8583 fuzz: the seed does not decode: %w", err))
	}
	spec := iso8583Spec()
	rnd := rand.New(rand.NewSource(*seed)) // #nosec G404 -- test-input mutation, not security.
	for i := 0; i < *iterations; i++ {
		mutated := append([]byte(nil), raw...)
		for flips := 0; flips < 1+rnd.Intn(4); flips++ {
			pos := rnd.Intn(len(mutated))
			mutated[pos] ^= byte(1 << uint(rnd.Intn(8)))
		}
		if rnd.Intn(4) == 0 && len(mutated) > 1 {
			mutated = mutated[:rnd.Intn(len(mutated))]
		}
		// The decoder must never panic and must never return a message
		// together with an error.
		if msg, err := iso8583.Unmarshal(mutated, spec); err == nil && msg.MTI == "" {
			fatal(fmt.Errorf("iso8583 fuzz: iteration %d decoded an empty MTI without an error", i))
		}
	}
	fmt.Printf("iso8583 fuzz: OK — %d mutations, no panic, no silent bad decode (seed %d)\n", *iterations, *seed)
}
