package authz

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func mintTestTicket(t *testing.T, priv ed25519.PrivateKey, aesKey []byte, claims TicketClaims) string {
	t.Helper()
	plain, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	ciphertext := gcm.Seal(nil, nonce, plain, []byte("SIFT-TKT.v1"))
	msg := append(append([]byte{}, nonce...), ciphertext...)
	signed := append([]byte("SIFT-TKT.v1"), 0)
	signed = append(signed, msg...)
	sig := ed25519.Sign(priv, signed)
	blob := append(append([]byte{}, msg...), sig...)
	return "SIFT-TKT.v1." + base64.RawURLEncoding.EncodeToString(blob)
}

func withTestTicketKeys(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	oldPub := ticketPublicKey
	oldAES := ticketAESKey
	ticketPublicKey = pub
	ticketAESKey = key
	t.Cleanup(func() { ticketPublicKey = oldPub; ticketAESKey = oldAES })
	_ = pub
	// return priv and also stash key via closure? easier return struct
	// but we need key too; store in globals for helper
	testAESKeyMu = key
	return priv
}

var testAESKeyMu [32]byte

func TestTicketVerifyConsumeTwoUses(t *testing.T) {
	priv := withTestTicketKeys(t)
	dir := t.TempDir()
	t.Setenv("SIFT_TICKET_LEDGER", filepath.Join(dir, "ledger.json"))
	now := time.Now().UTC()
	tok := mintTestTicket(t, priv, testAESKeyMu[:], TicketClaims{
		ID: "00112233445566778899aabbccddeeff", Target: "https://client.uz", MaxUses: 2,
		IssuedAt: now.Add(-time.Hour).Unix(), ExpiresAt: now.Add(24 * time.Hour).Unix(), Client: "Acme",
	})

	claims, remaining, err := ConsumeTicket(tok, "https://client.uz/api", now)
	if err != nil || claims.Client != "Acme" || remaining != 1 {
		t.Fatalf("first use: claims=%+v remaining=%d err=%v", claims, remaining, err)
	}
	_, remaining, err = ConsumeTicket(tok, "https://client.uz/other", now)
	if err != nil || remaining != 0 {
		t.Fatalf("second use: remaining=%d err=%v", remaining, err)
	}
	_, _, err = ConsumeTicket(tok, "https://client.uz/third", now)
	if err == nil {
		t.Fatal("expected third use to fail")
	}
}

func TestTicketTamperedExpiredWrongDomain(t *testing.T) {
	priv := withTestTicketKeys(t)
	dir := t.TempDir()
	t.Setenv("SIFT_TICKET_LEDGER", filepath.Join(dir, "ledger.json"))
	now := time.Now().UTC()
	base := TicketClaims{ID: "00112233445566778899aabbccddeeff", Target: "https://client.uz", MaxUses: 2, IssuedAt: now.Add(-time.Hour).Unix(), ExpiresAt: now.Add(24 * time.Hour).Unix(), Client: "Acme"}
	tok := mintTestTicket(t, priv, testAESKeyMu[:], base)

	// tamper
	parts := tok[len("SIFT-TKT.v1."):]
	raw, _ := base64.RawURLEncoding.DecodeString(parts)
	raw[20] ^= 1
	tampered := "SIFT-TKT.v1." + base64.RawURLEncoding.EncodeToString(raw)
	if _, err := VerifyTicketToken(tampered, "https://client.uz", now); err == nil {
		t.Fatal("expected tampered rejection")
	}

	// expired
	expired := mintTestTicket(t, priv, testAESKeyMu[:], TicketClaims{ID: "11112233445566778899aabbccddeeff", Target: "https://client.uz", MaxUses: 2, IssuedAt: now.Add(-48 * time.Hour).Unix(), ExpiresAt: now.Add(-1 * time.Hour).Unix(), Client: "Acme"})
	if _, err := VerifyTicketToken(expired, "https://client.uz", now); err == nil {
		t.Fatal("expected expired rejection")
	}

	// wrong domain
	if _, err := VerifyTicketToken(tok, "https://other.uz", now); err == nil {
		t.Fatal("expected wrong-domain rejection")
	}
}

func TestAdminlockPackageRemoved(t *testing.T) {
	// repo-root relative check when running in package dir
	_, err := os.Stat(filepath.Join("..", "adminlock"))
	if err == nil {
		t.Fatal("internal/adminlock package still exists")
	}
}

func TestTicketMachineIDMatchAndMismatch(t *testing.T) {
	priv := withTestTicketKeys(t)
	dir := t.TempDir()
	t.Setenv("SIFT_TICKET_LEDGER", filepath.Join(dir, "ledger.json"))
	now := time.Now().UTC()
	current := MachineID()

	good := mintTestTicket(t, priv, testAESKeyMu[:], TicketClaims{
		ID: "00112233445566778899aabbccddee01", Target: "https://client.uz", MaxUses: 2,
		IssuedAt: now.Add(-time.Hour).Unix(), ExpiresAt: now.Add(24 * time.Hour).Unix(), Client: "Acme", MachineID: current,
	})
	if _, err := VerifyTicketToken(good, "https://client.uz", now); err != nil {
		t.Fatalf("expected matching machine id to pass: %v", err)
	}

	bad := mintTestTicket(t, priv, testAESKeyMu[:], TicketClaims{
		ID: "00112233445566778899aabbccddee02", Target: "https://client.uz", MaxUses: 2,
		IssuedAt: now.Add(-time.Hour).Unix(), ExpiresAt: now.Add(24 * time.Hour).Unix(), Client: "Acme", MachineID: "MACH-deadbeefdeadbeef",
	})
	if _, err := VerifyTicketToken(bad, "https://client.uz", now); err == nil {
		t.Fatal("expected machine id mismatch to fail")
	}

	// empty machine_id means not node-locked
	nolock := mintTestTicket(t, priv, testAESKeyMu[:], TicketClaims{
		ID: "00112233445566778899aabbccddee03", Target: "https://client.uz", MaxUses: 2,
		IssuedAt: now.Add(-time.Hour).Unix(), ExpiresAt: now.Add(24 * time.Hour).Unix(), Client: "Acme",
	})
	if _, err := VerifyTicketToken(nolock, "https://client.uz", now); err != nil {
		t.Fatalf("expected empty machine id to pass: %v", err)
	}
}

func TestInspectTicketDoesNotConsume(t *testing.T) {
	priv := withTestTicketKeys(t)
	dir := t.TempDir()
	t.Setenv("SIFT_TICKET_LEDGER", filepath.Join(dir, "ledger.json"))
	now := time.Now().UTC()
	tok := mintTestTicket(t, priv, testAESKeyMu[:], TicketClaims{
		ID: "00112233445566778899aabbccddee10", Target: "https://client.uz", MaxUses: 2,
		IssuedAt: now.Add(-time.Hour).Unix(), ExpiresAt: now.Add(24 * time.Hour).Unix(), Client: "Acme",
	})

	ins, err := InspectTicket(tok, now)
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if !ins.SignatureValid || ins.Expired || ins.Remaining != 2 || ins.Uses != 0 {
		t.Fatalf("unexpected inspection: %+v", ins)
	}
	// inspect again - should still not consume
	ins2, err := InspectTicket(tok, now)
	if err != nil {
		t.Fatalf("inspect2: %v", err)
	}
	if ins2.Remaining != 2 || ins2.Uses != 0 {
		t.Fatalf("inspect consumed uses: %+v", ins2)
	}
}

func TestLedgerCorruptionRecoveryFallback(t *testing.T) {
	priv := withTestTicketKeys(t)
	dir := t.TempDir()
	ledger := filepath.Join(dir, "ledger.json")
	t.Setenv("SIFT_TICKET_LEDGER", ledger)
	now := time.Now().UTC()
	tok := mintTestTicket(t, priv, testAESKeyMu[:], TicketClaims{
		ID: "00112233445566778899aabbccddee11", Target: "https://client.uz", MaxUses: 2,
		IssuedAt: now.Add(-time.Hour).Unix(), ExpiresAt: now.Add(24 * time.Hour).Unix(), Client: "Acme",
	})
	// corrupt ledger
	if err := os.WriteFile(ledger, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, remaining, err := ConsumeTicket(tok, "https://client.uz", now)
	if err != nil {
		t.Fatalf("consume after corruption should recover: %v", err)
	}
	if remaining != 1 {
		t.Fatalf("remaining=%d want 1", remaining)
	}
	// corrupt file should have been moved aside
	matches, _ := filepath.Glob(ledger + ".corrupt-*")
	if len(matches) == 0 {
		t.Fatalf("expected corrupt backup file")
	}
}
