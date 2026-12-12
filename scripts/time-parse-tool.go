//go:build ignore

// time-parse-tool.go — parse timestamps and durations with Go's time package
// for the differential comparison against the portal's parsers.
//
// Input: one JSON object per line: {"kind":"time"|"duration","value":"..."}.
// Output: "ok <ns>" or "err".

package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"time"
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
			fmt.Fprintln(os.Stderr, "time-parse-tool:", err)
			os.Exit(1)
		}
		switch item.Kind {
		case "time":
			t, err := time.Parse(time.RFC3339Nano, item.Value)
			if err != nil {
				t, err = time.Parse(time.RFC3339, item.Value)
			}
			if err != nil {
				fmt.Fprintln(out, "err")
			} else {
				// Normalized UTC form: UnixNano overflows outside 1678-2262,
				// so the comparison is on the time itself, not an int64.
				fmt.Fprintf(out, "ok %s\n", t.UTC().Format("2006-01-02T15:04:05.999999999Z"))
			}
		case "duration":
			d, err := time.ParseDuration(item.Value)
			if err != nil {
				fmt.Fprintln(out, "err")
			} else {
				fmt.Fprintf(out, "ok %d\n", int64(d))
			}
		default:
			fmt.Fprintln(os.Stderr, "time-parse-tool: unknown kind", item.Kind)
			os.Exit(1)
		}
	}
	if err := in.Err(); err != nil {
		fmt.Fprintln(os.Stderr, "time-parse-tool:", err)
		os.Exit(1)
	}
}
