// Package logicfuzz builds the deterministic half of the stateful fintech
// business-logic fuzzer: the financial invariant mutators. No model, no
// randomness - every case is derived from the input spec and the session, so
// two runs produce the same attack sequence and a finding is reproducible.
package logicfuzz

import (
	"fmt"
	"math"
	"strconv"
)

// BoundaryAmounts returns the arithmetic boundary values a money field is
// tested with, in a fixed order: negative, zero, sub-cent precision, the
// float64 exact integer limit and the int64 overflow edge. Each is a string
// because that is what the wire carries: a fuzzer must send "0.0001" as the
// client would, not a re-formatted float.
func BoundaryAmounts() []string {
	return []string{
		"-100.00",                            // negative credit
		"0.00",                               // zero transfer
		"0.0001",                             // sub-cent precision drift
		"0.005",                              // half-cent rounding
		strconv.FormatInt(1<<53, 10),         // float64 loses integer precision
		strconv.FormatInt(math.MaxInt64, 10), // int64 overflow
		"9223372036854775808",                // MaxInt64 + 1: wraps negative
	}
}

// Case is one cross-account pollution attempt: the session's own value and the
// value sent in the request, with the reason a server must refuse it.
type Case struct {
	Field        string `json:"field"`
	SessionValue string `json:"session_value"`
	RequestValue string `json:"request_value"`
	Why          string `json:"why"`
}

// CrossAccountCases pairs the authenticated session identity with a
// mismatched resource owner and currency: body, path and claim must agree,
// and a server that trusts the body over the session lets one customer spend
// another's money.
func CrossAccountCases(sessionAccount, sessionCurrency string) []Case {
	other := sessionAccount + "-other"
	return []Case{
		{Field: "account_id", SessionValue: sessionAccount, RequestValue: other,
			Why: "body account_id differs from the session's account"},
		{Field: "user_id", SessionValue: sessionAccount, RequestValue: other,
			Why: "body user_id differs from the authenticated subject"},
		{Field: "currency", SessionValue: sessionCurrency, RequestValue: otherCurrency(sessionCurrency),
			Why: "body currency differs from the account's currency"},
	}
}

// otherCurrency flips a known ISO code to a different one; unknown input gets
// a clearly foreign placeholder rather than the same value.
func otherCurrency(c string) string {
	switch c {
	case "UZS":
		return "USD"
	case "USD":
		return "UZS"
	case "":
		return "XXX"
	}
	return "UZS"
}

// IdempotencyReplays returns n identical keys: the same Idempotency-Key (or
// transaction nonce) sent from concurrent goroutines must charge exactly once.
func IdempotencyReplays(key string, n int) []string {
	if n < 0 {
		n = 0
	}
	out := make([]string, n)
	for i := range out {
		out[i] = key
	}
	return out
}

// FreshNonces returns n distinct keys for the control leg, so a replay test
// can prove the server is not simply rejecting every repeated key.
func FreshNonces(prefix string, n int) []string {
	if n < 0 {
		n = 0
	}
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%s-%04d", prefix, i)
	}
	return out
}
