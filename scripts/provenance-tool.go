//go:build ignore

// provenance-tool.go emits an unsigned in-toto statement with an SLSA
// provenance v0.2 predicate for the artifacts in a directory.
//
// It is run by scripts/build-all.sh after the binaries are built. The
// statement is deterministic for the same inputs (sorted files, no
// timestamps), so it can be regenerated and compared. It is a local
// statement, not a SLSA Build L4 provenance: L4 requires a hardened,
// isolated build service that signs the attestation, and a local script
// cannot honestly claim that. The predicate says so (reproducible: false,
// environment completeness false).
//
//	go run scripts/provenance-tool.go -dir bin -out bin/provenance.intoto.json -version 0.22.0 -revision $(git rev-parse HEAD)
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

type statement struct {
	Type          string         `json:"_type"`
	Subject       []subject      `json:"subject"`
	PredicateType string         `json:"predicateType"`
	Predicate     map[string]any `json:"predicate"`
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- the directory is a build output selected by the release script.
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func main() {
	dir := flag.String("dir", "", "directory of built artifacts")
	out := flag.String("out", "", "output statement file (must be inside -dir)")
	version := flag.String("version", "", "release version")
	revision := flag.String("revision", "", "source git revision")
	entry := flag.String("entrypoint", "scripts/build-all.sh", "build entry point")
	flag.Parse()
	if *dir == "" || *out == "" {
		fmt.Fprintln(os.Stderr, "provenance-tool: -dir and -out are required")
		os.Exit(2)
	}

	entries, err := os.ReadDir(*dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "provenance-tool:", err)
		os.Exit(1)
	}
	var subjects []subject
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		path := filepath.Join(*dir, name)
		if path == *out || strings.HasSuffix(name, ".intoto.json") {
			continue
		}
		sum, err := hashFile(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, "provenance-tool:", err)
			os.Exit(1)
		}
		subjects = append(subjects, subject{Name: name, Digest: map[string]string{"sha256": sum}})
	}
	sort.Slice(subjects, func(i, j int) bool { return subjects[i].Name < subjects[j].Name })

	configSource := map[string]any{
		"uri":        "git+https://github.com/asadbekabdulboqiyev/sift",
		"entryPoint": *entry,
	}
	var materials []map[string]any
	if *revision != "" {
		configSource["digest"] = map[string]string{"sha1": *revision}
		materials = append(materials, map[string]any{
			"uri":    "git+https://github.com/asadbekabdulboqiyev/sift",
			"digest": map[string]string{"sha1": *revision},
		})
	}

	st := statement{
		Type:          "https://in-toto.io/Statement/v0.1",
		Subject:       subjects,
		PredicateType: "https://slsa.dev/provenance/v0.2",
		Predicate: map[string]any{
			"builder":   map[string]any{"id": "local:scripts/build-all.sh"},
			"buildType": "https://github.com/asadbekabdulboqiyev/sift/build-all@v1",
			"invocation": map[string]any{
				"configSource": configSource,
				"parameters": map[string]any{
					"version": *version,
					"go":      "go build -trimpath -buildvcs=false -ldflags=-s -w -buildid=",
				},
			},
			"metadata": map[string]any{
				"buildInvocationId": *version,
				// Honest completeness: the script knows its parameters and
				// materials, not the full environment, and does not itself
				// prove reproducibility (make repro does, for this host).
				"completeness": map[string]bool{"parameters": true, "environment": false, "materials": true},
				"reproducible": false,
			},
			"materials": materials,
		},
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, "provenance-tool:", err)
		os.Exit(1)
	}
	if err := os.WriteFile(*out, append(raw, '\n'), 0o644); err != nil { // #nosec G306 -- provenance is a public artifact.
		fmt.Fprintln(os.Stderr, "provenance-tool:", err)
		os.Exit(1)
	}
	fmt.Printf("provenance: %s (%d subjects)\n", *out, len(subjects))
}
