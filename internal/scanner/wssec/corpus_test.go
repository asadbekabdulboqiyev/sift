package wssec

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// wsCorpusCase is one WebSocket server personality. respond maps a client
// message to a reply and an optional close-after.
type wsCorpusCase struct {
	name    string
	respond func(msg string, n int) (reply string, closeAfter bool)
	want    []string
	absent  []string
	note    string
}

func hasID(report Report, id string) bool {
	_, ok := hasFinding(report, id)
	return ok
}

// TestCorpusBenignAndMalicious is the WebSocket corpus: public FX broadcasts
// are not CSWSH data leakage, error/ack frames are not data access, and real
// balance/admin/injection/limiter behavior is still detected.
func TestCorpusBenignAndMalicious(t *testing.T) {
	t.Parallel()
	cases := []wsCorpusCase{
		// --- benign ---
		{
			name:    "public-fx-ticker",
			respond: func(string, int) (string, bool) { return `{"symbol":"USD/UZS","rate":12500.5,"ts":1766220600}`, false },
			absent:  []string{"unauth-frame-access", "privilege-escalation-frame", "cswsh-origin-accepted"},
			note:    "benign public feed",
		},
		{
			name:    "public-rates-quote",
			respond: func(string, int) (string, bool) { return `{"base":"USD","quote":"UZS","price":12500}`, false },
			absent:  []string{"unauth-frame-access", "privilege-escalation-frame", "cswsh-origin-accepted"},
			note:    "benign public feed",
		},
		{
			name:    "ack-ok",
			respond: func(string, int) (string, bool) { return `{"ok":true}`, false },
			want:    []string{"cswsh-origin-accepted"},
			absent:  []string{"unauth-frame-access", "privilege-escalation-frame"},
		},
		{
			name:    "error-unauthorized",
			respond: func(string, int) (string, bool) { return `{"error":"unauthorized"}`, false },
			want:    []string{"cswsh-origin-accepted"},
			absent:  []string{"unauth-frame-access", "privilege-escalation-frame"},
		},
		{
			name:    "price-49-99",
			respond: func(string, int) (string, bool) { return `{"price":49.99}`, false },
			absent:  []string{"frame-injection-echo"},
		},
		{
			name:    "rate-1337-5",
			respond: func(string, int) (string, bool) { return `{"rate":1337.5}`, false },
			absent:  []string{"frame-injection-echo"},
		},
		{
			name:    "role-user-balance",
			respond: func(string, int) (string, bool) { return `{"account":"a","balance":10,"role":"user"}`, false },
			want:    []string{"unauth-frame-access"},
			absent:  []string{"privilege-escalation-frame"},
		},

		// --- malicious ---
		{
			name:    "admin-role",
			respond: func(string, int) (string, bool) { return `{"account":"admin","balance":1,"role":"admin"}`, false },
			want:    []string{"unauth-frame-access", "privilege-escalation-frame"},
		},
		{
			name: "iban-holder",
			respond: func(string, int) (string, bool) {
				return `{"iban":"UZ08010011234567890123456","holder":"ALICE"}`, false
			},
			want: []string{"unauth-frame-access"},
		},
		{
			name: "injection-echo",
			respond: func(msg string, _ int) (string, bool) {
				return `{"echo":` + quoteJSON(msg) + `}`, false
			},
			want: []string{"frame-injection-echo"},
		},
		{
			name: "injection-evaluated",
			respond: func(msg string, _ int) (string, bool) {
				if strings.Contains(msg, "{{7*191}}") {
					return `{"result":"1337"}`, false
				}
				return `{"ok":true}`, false
			},
			want: []string{"frame-injection-echo"},
		},
		{
			name:    "injection-sql-error",
			respond: func(string, int) (string, bool) { return `SQL syntax error near "' OR 1=1--"`, false },
			want:    []string{"frame-injection-echo"},
		},
		{
			name: "burst-close",
			respond: func(msg string, _ int) (string, bool) {
				if msg == "" || msg == "ping" {
					return "", true
				}
				return `{"error":"denied"}`, false
			},
			want: []string{"frame-rate-limited"},
		},
		{
			name:    "burst-open",
			respond: func(string, int) (string, bool) { return `{"error":"denied"}`, false },
			want:    []string{"no-frame-rate-limit"},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := startWSServer(t, func(conn net.Conn, rw *bufio.ReadWriter, req *http.Request) {
				for n := 0; ; n++ {
					_, payload, err := readClientFrame(rw.Reader)
					if err != nil {
						return
					}
					reply, closeAfter := tc.respond(string(payload), n)
					if reply != "" {
						_ = writeServerFrame(rw, 0x1, []byte(reply), false, true)
						_ = rw.Flush()
					}
					if closeAfter {
						_ = writeServerFrame(rw, 0x8, []byte{0x03, 0xE9}, false, true)
						_ = rw.Flush()
						return
					}
				}
			})
			report, err := Scan(context.Background(), Config{TargetURL: srv.URL, Timeout: 2 * time.Second, MaxBurst: 6, MaxFrames: 16})
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			for _, id := range tc.want {
				if !hasID(report, id) {
					t.Fatalf("missing %q: %+v (notes %v)", id, report.Findings, report.Notes)
				}
			}
			for _, id := range tc.absent {
				if hasID(report, id) {
					t.Fatalf("unexpected %q: %+v", id, report.Findings)
				}
			}
			if tc.note != "" {
				joined := strings.Join(report.Notes, " | ")
				if !strings.Contains(joined, tc.note) {
					t.Fatalf("notes %q do not contain %q", joined, tc.note)
				}
			}
		})
	}
}

// quoteJSON keeps the echo case honest without importing encoding/json twice.
func quoteJSON(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}
