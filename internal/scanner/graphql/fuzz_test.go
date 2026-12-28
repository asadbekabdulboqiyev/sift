package graphql

// fuzz_test.go - GraphQL responses are attacker-controlled JSON. The helpers
// that read them (data/errors/schema, alias counting, introspection detection)
// must never panic on any shape.

import (
	"encoding/json"
	"testing"
)

// FuzzResponseShape feeds arbitrary JSON to the response helpers.
func FuzzResponseShape(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{"data":{"__typename":"Query"}}`),
		[]byte(`{"data":{"q0":"Query","q1":"Query"}}`),
		[]byte(`{"data":{"__schema":{"queryType":{"name":"Query"},"types":[]}}}`),
		[]byte(`{"data":{"__schema":{}}}`),
		[]byte(`{"data":null,"errors":[{"message":"depth limit"}]}`),
		[]byte(`{"errors":[{"message":"introspection disabled"}]}`),
		[]byte(`[]`),
		[]byte(`null`),
		[]byte(`{"data":{"__schema":{"types":"not-an-array"}}}`),
		[]byte("\xff\xfe\x00\x01"),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<20 {
			t.Skip()
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			return
		}
		q := queryResponse{raw: m}
		d, ok := q.data()
		_ = q.errors()
		if !ok {
			return
		}
		if n := aliasResultsResolved(d, 64); n < 0 || n > 64 {
			t.Fatalf("alias count out of range: %d", n)
		}
		if sch, ok := q.schema(); ok {
			_ = introspectionExposed(sch)
		}
	})
}
