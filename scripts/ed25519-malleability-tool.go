//go:build ignore

// ed25519-malleability-tool.go — the Go half of the Wycheproof-style
// Ed25519 edge-case comparison.
//
// It loads a sealed certificate fixture, derives the signed payload, and
// checks that:
//
//   - the genuine (public key, payload, signature) triple verifies;
//   - the malleated signature S' = S + L (L = the Ed25519 group order) is
//     REJECTED, because RFC 8032 requires 0 <= S < L;
//   - a small-order / zero public key is rejected.
//
//	go run scripts/ed25519-malleability-tool.go web/trust-portal/sample/certificates/genuine.json

package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: ed25519-malleability-tool.go <certificate.json>")
		os.Exit(2)
	}
	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	var c certificate.Certificate
	if err := json.Unmarshal(raw, &c); err != nil {
		panic(err)
	}
	msg, err := certificate.SignedPayload(&c)
	if err != nil {
		panic(err)
	}
	pub, err := hex.DecodeString(c.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		panic("bad public key")
	}
	sig, err := hex.DecodeString(c.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		panic("bad signature")
	}

	// L = 2^252 + 27742317777372353535851937790883648493, little-endian in S.
	order, _ := hex.DecodeString("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
	mal := append([]byte(nil), sig...)
	carry := 0
	for i := 0; i < 32; i++ {
		v := int(mal[32+i]) + int(order[i]) + carry
		mal[32+i] = byte(v)
		carry = v >> 8
	}

	fmt.Printf("genuine=%t malleated=%t zeroKey=%t\n",
		ed25519.Verify(pub, msg, sig),
		ed25519.Verify(pub, msg, mal),
		ed25519.Verify(make([]byte, ed25519.PublicKeySize), msg, sig),
	)
}
