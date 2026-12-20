package fapi

// fuzz_test.go - token segments are attacker-controlled. The offline audit and
// the forge helpers must never panic on arbitrary strings.

import "testing"

// FuzzTokenSegments feeds arbitrary token text to the offline audit and the
// forging helpers.
func FuzzTokenSegments(f *testing.F) {
	seeds := []string{
		"",
		"a.b.c",
		"eyJhbGciOiJub25lIn0.eyJzdWIiOiJhIn0.",
		"eyJhbGciOiJIUzI1NiIsImtpZCI6Ii4uLy4uL2V0Yy9wYXNzd2QifQ.eyJleHAiOjF9.c2ln",
		"%%%..%%%",
		"\xff\xfe.\x00.\x01",
		"a.b.c.d",
		"...",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<16 {
			t.Skip()
		}
		tok := string(raw)
		_ = AuditToken(tok)
		_ = weakSecret(tok)
		_ = forgeNone(tok)
		_ = forgeHeader(tok, map[string]any{"kid": "x", "jku": nil})
		_ = resign(tok, "secret", func(m map[string]any) { m["role"] = "admin" })
	})
}
