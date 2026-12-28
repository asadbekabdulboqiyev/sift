//go:build ignore

// json-enc-tool.go — encode a corpus with Go's encoding/json for the
// differential comparison against the portal's goQuote/goFloat port.
//
// Input: one JSON value per line, each {"kind":"str"|"float","value":...}
// (floats are sent as their exact decimal string, parsed with ParseFloat).
// Output: one json.Marshal result per line.
//
//	go run scripts/json-enc-tool.go < corpus.jsonl

package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
)

func main() {
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	for in.Scan() {
		var item struct {
			Kind  string `json:"kind"`
			Value string `json:"value"`
		}
		if err := json.Unmarshal(in.Bytes(), &item); err != nil {
			fmt.Fprintln(os.Stderr, "json-enc-tool:", err)
			os.Exit(1)
		}
		var v any
		switch item.Kind {
		case "str":
			v = item.Value
		case "float":
			f, err := strconv.ParseFloat(item.Value, 64)
			if err != nil {
				fmt.Fprintln(os.Stderr, "json-enc-tool: float:", err)
				os.Exit(1)
			}
			v = f
		default:
			fmt.Fprintln(os.Stderr, "json-enc-tool: unknown kind", item.Kind)
			os.Exit(1)
		}
		b, err := json.Marshal(v)
		if err != nil {
			fmt.Fprintln(os.Stderr, "json-enc-tool:", err)
			os.Exit(1)
		}
		fmt.Fprintln(out, string(b))
	}
	if err := in.Err(); err != nil {
		fmt.Fprintln(os.Stderr, "json-enc-tool:", err)
		os.Exit(1)
	}
}
