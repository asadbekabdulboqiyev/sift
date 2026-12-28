package authz

// fuzz_targets_test.go — coverage-guided fuzzing for the authorization policy
// decoder. A policy file decides what traffic is allowed, so it is parsed
// defensively: malformed JSON must be a clean error, never a panic.

import (
	"encoding/json"
	"testing"
)

// FuzzPolicyUnmarshal feeds arbitrary bytes to the Policy JSON decoder.
func FuzzPolicyUnmarshal(f *testing.F) {
	seeds := []string{
		`{}`,
		`null`,
		`[]`,
		`{"mode":"strict"}`,
		`{"mode":"permissive","allow_private":true}`,
		`{"mode":1}`,
		`{"rules":[{"pattern":"10.0.0.0/8","until":"2025-01-01T00:00:00Z"}]}`,
		`{"rules":[{"pattern":"127.0.0.1","approver":"qa","ticket":"CHG-1"}]}`,
		`{"mode":"unknown-mode"}`,
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<18 {
			t.Skip()
		}
		var p Policy
		_ = json.Unmarshal(data, &p)
	})
}

// FuzzRuleUnmarshal feeds arbitrary bytes to the Rule JSON decoder, including
// its custom expiry handling.
func FuzzRuleUnmarshal(f *testing.F) {
	seeds := []string{
		`{}`,
		`null`,
		`{"pattern":"10.0.0.0/8"}`,
		`{"pattern":"x","until":"not-a-time"}`,
		`{"pattern":"x","until":"2025-01-01T00:00:00Z"}`,
		`{"pattern":"x","until":"0001-01-01T00:00:00Z"}`,
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<18 {
			t.Skip()
		}
		var r Rule
		_ = json.Unmarshal(data, &r)
	})
}
