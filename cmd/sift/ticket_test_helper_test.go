package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
)

func installTestTicket(t *testing.T, target string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil { t.Fatal(err) }
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil { t.Fatal(err) }
	restore := authz.SetTicketKeysForTest(pub, key)
	t.Cleanup(restore)
	t.Setenv("SIFT_TICKET_LEDGER", t.TempDir()+"/ledger.json")
	now := time.Now().UTC()
	claims := authz.TicketClaims{ID: "00112233445566778899aabbccddeeff", Target: target, MaxUses: 100, IssuedAt: now.Add(-time.Hour).Unix(), ExpiresAt: now.Add(24 * time.Hour).Unix(), Client: "test"}
	plain, _ := json.Marshal(claims)
	block, _ := aes.NewCipher(key[:])
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, 12)
	_, _ = rand.Read(nonce)
	ciphertext := gcm.Seal(nil, nonce, plain, []byte("SIFT-TKT.v1"))
	msg := append(append([]byte{}, nonce...), ciphertext...)
	signed := append([]byte("SIFT-TKT.v1"), 0)
	signed = append(signed, msg...)
	sig := ed25519.Sign(priv, signed)
	blob := append(append([]byte{}, msg...), sig...)
	tok := "SIFT-TKT.v1." + base64.RawURLEncoding.EncodeToString(blob)
	t.Setenv("SIFT_TICKET", tok)
}
