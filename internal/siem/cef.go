package siem

// cef.go — Common Event Format (CEF) rendering of an Event.
//
// CEF is the de-facto format of ArcSight/Splunk/QRadar connectors:
//
//	CEF:0|Vendor|Product|Version|SignatureID|Name|Severity|Extension
//
// The header fields escape "|" and "\", the extension escapes "\", "=" and
// newlines. Rendering is deterministic: extension keys are sorted, and the
// numeric severity is fixed per severity name, so the same Event always
// produces the same line.

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// CEF identity of Sift events.
const (
	CEFVendor  = "Sift"
	CEFProduct = "Sift"
	CEFVersion = "0.19"
)

// CEFSeverity maps a Sift severity name to the CEF 0-10 scale. Unknown names
// parse as a number when possible and otherwise fall back to 5 (medium).
func CEFSeverity(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 10
	case "high":
		return 8
	case "medium", "warning", "warn":
		return 5
	case "low":
		return 3
	case "info", "informational":
		return 1
	}
	if n, err := strconv.Atoi(strings.TrimSpace(sev)); err == nil && n >= 0 && n <= 10 {
		return n
	}
	return 5
}

// cefHeaderEscape escapes a CEF header field.
func cefHeaderEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "|", `\|`)
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return s
}

// cefExtEscape escapes a CEF extension value.
func cefExtEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "=", `\=`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	s = strings.ReplaceAll(s, "\r", `\r`)
	return s
}

// CEF renders ev as one CEF line. The signature id is the event's "event"
// field when present, else its source; the name is the message.
func CEF(ev Event) string {
	sigID := ev.Source
	if v := ev.Fields["event"]; v != "" {
		sigID = v
	}
	if sigID == "" {
		sigID = "sift"
	}
	ts := ev.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	ext := make([]string, 0, len(ev.Fields)+1)
	ext = append(ext, "rt="+strconv.FormatInt(ts.UnixMilli(), 10))
	keys := make([]string, 0, len(ev.Fields))
	for k := range ev.Fields {
		if k == "event" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		ext = append(ext, cefExtEscape(k)+"="+cefExtEscape(ev.Fields[k]))
	}
	return fmt.Sprintf("CEF:0|%s|%s|%s|%s|%s|%d|%s",
		cefHeaderEscape(CEFVendor),
		cefHeaderEscape(CEFProduct),
		cefHeaderEscape(CEFVersion),
		cefHeaderEscape(sigID),
		cefHeaderEscape(ev.Message),
		CEFSeverity(ev.Severity),
		strings.Join(ext, " "),
	)
}
