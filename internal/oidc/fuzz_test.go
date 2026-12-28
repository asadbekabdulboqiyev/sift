package oidc

// fuzz_test.go - an id_token arrives from the identity provider over the
// network: its bytes are hostile until verified. The parser and the claim
// helpers that consume its output must answer with an error, never a panic.

import "testing"

// FuzzTokenParsing feeds arbitrary strings to the JWT parser and to the claim
// helpers that read its result.
func FuzzTokenParsing(f *testing.F) {
	for _, seed := range []string{
		"",
		"a.b.c",
		"...",
		"e30.e30.e30", // {} {} {} - three empty JSON objects
		"eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.",
		"%%%%.%%%%.%%%%",
		"eyJhdWQiOlsicyIsMV0sImV4cCI6IjEifQ.e30.e30",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, raw string) {
		header, claims, signingInput, sig, err := parseJWT(raw)
		if err != nil {
			// Even the big-integer decoder is reached with hostile strings.
			_, _ = decodeBigInt(raw)
			return
		}
		if header == nil || claims == nil {
			t.Fatal("parseJWT succeeded but returned nil header/claims")
		}
		if signingInput == "" {
			t.Fatal("parseJWT succeeded without a signing input")
		}
		_ = len(sig)

		for _, key := range []string{"aud", "exp", "iat", "nbf", "sub", "iss"} {
			_ = audienceContains(claims[key], "sift")
			_, _ = numericClaim(claims[key])
		}
		for _, v := range header {
			_, _ = numericClaim(v)
		}
		_, _ = decodeBigInt(raw)
	})
}
