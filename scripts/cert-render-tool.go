//go:build ignore

// cert-render-tool.go — render assessments with the Go HTML renderer for the
// JS port's differential fuzz test.
//
// It reads one JSON object per line from stdin:
//
//	{"version":"ss-cert/v3","assessment":{...}}
//
// and writes one base64-encoded rendered page per line, so the JavaScript port
// (web/trust-portal/certificate.mjs) can be compared byte for byte against the
// reference for arbitrary inputs.
//
//	go run scripts/cert-render-tool.go < cases.jsonl

package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"

	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
)

func main() {
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	for in.Scan() {
		line := in.Bytes()
		if len(line) == 0 {
			continue
		}
		var c struct {
			Version    string                 `json:"version"`
			Assessment certificate.Assessment `json:"assessment"`
		}
		if err := json.Unmarshal(line, &c); err != nil {
			fmt.Fprintln(os.Stderr, "cert-render-tool:", err)
			os.Exit(1)
		}
		page := certificate.RenderHTMLMeta(c.Assessment, certificate.DocumentMeta{Version: c.Version})
		fmt.Fprintln(out, base64.StdEncoding.EncodeToString([]byte(page)))
	}
	if err := in.Err(); err != nil {
		fmt.Fprintln(os.Stderr, "cert-render-tool:", err)
		os.Exit(1)
	}
}
