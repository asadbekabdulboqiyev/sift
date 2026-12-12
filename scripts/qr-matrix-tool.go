//go:build ignore

// qr-matrix-tool.go — print QR matrices from the Go encoder for the JS port's
// differential comparison.
//
// Input: one payload per line (raw text).
// Output: one line per payload: rows joined by '/', '1' = dark module.
//
//	go run scripts/qr-matrix-tool.go < payloads.txt

package main

import (
	"bufio"
	"fmt"
	"os"

	"github.com/asadbekabdulboqiyev/sift/internal/sealqr"
)

func main() {
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	for in.Scan() {
		text := in.Text()
		m, err := sealqr.Encode(text, sealqr.ECM)
		if err != nil {
			fmt.Fprintln(out, "ERR")
			continue
		}
		for r := range m {
			for c := range m[r] {
				if m[r][c] {
					out.WriteByte('1')
				} else {
					out.WriteByte('0')
				}
			}
			if r != len(m)-1 {
				out.WriteByte('/')
			}
		}
		out.WriteByte('\n')
	}
	if err := in.Err(); err != nil {
		fmt.Fprintln(os.Stderr, "qr-matrix-tool:", err)
		os.Exit(1)
	}
}
