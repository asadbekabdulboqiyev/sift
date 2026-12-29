package authz

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	ticketPrefix = "SIFT-TKT.v1"
	ticketAAD    = "SIFT-TKT.v1"
	ticketNonce  = 12
)

var ticketPublicKey = ed25519.PublicKey{0x04, 0x15, 0x63, 0xb8, 0x87, 0x5e, 0x9a, 0x42, 0xdb, 0x1e, 0xfe, 0x2b, 0xf9, 0xbd, 0x4a, 0x5b, 0x0f, 0x1b, 0x8a, 0xf9, 0x0a, 0x5a, 0x2e, 0x92, 0xbf, 0xeb, 0x4b, 0x8e, 0xee, 0x3c, 0x08, 0xe0}
var ticketAESKey = [32]byte{0x8b, 0x75, 0x30, 0x33, 0x18, 0xce, 0x81, 0xcd, 0x24, 0x49, 0xd5, 0x9b, 0x7a, 0xd0, 0x23, 0x7d, 0x0a, 0xcd, 0xba, 0x20, 0xf4, 0x35, 0x4f, 0xae, 0x4e, 0x85, 0x6b, 0x55, 0x07, 0x2b, 0xb8, 0x85}

type TicketClaims struct {
	ID        string `json:"id"`
	Target    string `json:"target"`
	MaxUses   int    `json:"max_uses"`
	IssuedAt  int64  `json:"issued_at"`
	ExpiresAt int64  `json:"expires_at"`
	Client    string `json:"client"`
	MachineID string `json:"machine_id,omitempty"`
}

type ticketLedger struct {
	Uses map[string]int `json:"uses"`
}

func TicketDenialMessage() string {
	return "External active testing requires a valid encrypted Ticket (`--ticket SIFT-TKT.v1...`). Localhost (127.0.0.1) and `--passive` scans remain free. Run `sift id` if node-locking is requested and contact @asadbekabdulboqiyev on Telegram to obtain a ticket."
}

func VerifyTicketToken(token string, target string, now time.Time) (TicketClaims, error) {
	claims, err := parseTicket(token)
	if err != nil {
		return TicketClaims{}, err
	}
	if now.Unix() >= claims.ExpiresAt {
		return TicketClaims{}, errors.New("ticket expired")
	}
	if !ticketTargetMatches(claims.Target, target) {
		return TicketClaims{}, fmt.Errorf("ticket target %q does not match requested target", claims.Target)
	}
	if strings.TrimSpace(claims.MachineID) != "" {
		current := MachineID()
		if strings.TrimSpace(claims.MachineID) != current {
			return TicketClaims{}, fmt.Errorf("ticket machine_id mismatch (run `sift id`)")
		}
	}
	return claims, nil
}

// TicketInspection is a safe, non-consuming view of a ticket.
type TicketInspection struct {
	Claims         TicketClaims
	SignatureValid bool
	Expired        bool
	MachineMatch   bool
	MachineCurrent string
	Uses           int
	Remaining      int
}

// InspectTicket verifies/decrypts a ticket and reports local ledger usage without consuming a use.
func InspectTicket(token string, now time.Time) (TicketInspection, error) {
	claims, err := parseTicket(token)
	if err != nil {
		return TicketInspection{}, err
	}
	used, err := ReadTicketUses(claims.ID)
	if err != nil {
		return TicketInspection{}, err
	}
	remaining := claims.MaxUses - used
	if remaining < 0 {
		remaining = 0
	}
	current := MachineID()
	machineMatch := strings.TrimSpace(claims.MachineID) == "" || strings.TrimSpace(claims.MachineID) == current
	return TicketInspection{
		Claims:         claims,
		SignatureValid: true,
		Expired:        now.Unix() >= claims.ExpiresAt,
		MachineMatch:   machineMatch,
		MachineCurrent: current,
		Uses:           used,
		Remaining:      remaining,
	}, nil
}

// ReadTicketUses returns locally recorded uses for a ticket id (no increment).
func ReadTicketUses(ticketID string) (int, error) {
	path, err := ticketLedgerPath()
	if err != nil {
		return 0, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return 0, err
	}
	lockPath := path + ".lock"
	lock, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return 0, err
	}
	defer func() { _ = lock.Close() }()
	if err := lockTicketFile(lock); err != nil {
		return 0, err
	}
	defer func() { _ = unlockTicketFile(lock) }()
	led, err := readTicketLedger(path)
	if err != nil {
		return 0, err
	}
	return led.Uses[ticketID], nil
}

// ConsumeTicket verifies the ticket and atomically consumes one local use.
// It returns claims, remaining uses, and error.
func ConsumeTicket(token string, target string, now time.Time) (TicketClaims, int, error) {
	claims, err := VerifyTicketToken(token, target, now)
	if err != nil {
		return TicketClaims{}, 0, err
	}
	remaining, err := consumeTicketUse(claims, now)
	if err != nil {
		return TicketClaims{}, 0, err
	}
	return claims, remaining, nil
}

func parseTicket(token string) (TicketClaims, error) {
	var t TicketClaims
	token = strings.TrimSpace(token)
	if !strings.HasPrefix(token, ticketPrefix+".") {
		return t, errors.New("invalid ticket format")
	}
	enc := strings.TrimPrefix(token, ticketPrefix+".")
	blob, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return t, errors.New("invalid ticket encoding")
	}
	if len(blob) < ticketNonce+ed25519.SignatureSize+16 {
		return t, errors.New("invalid ticket")
	}
	sig := blob[len(blob)-ed25519.SignatureSize:]
	msg := blob[:len(blob)-ed25519.SignatureSize]
	signed := make([]byte, 0, len(ticketAAD)+1+len(msg))
	signed = append(signed, []byte(ticketAAD)...)
	signed = append(signed, 0)
	signed = append(signed, msg...)
	if !ed25519.Verify(ticketPublicKey, signed, sig) {
		return t, errors.New("ticket signature verification failed")
	}
	nonce := msg[:ticketNonce]
	ciphertext := msg[ticketNonce:]
	block, err := aes.NewCipher(ticketAESKey[:])
	if err != nil {
		return t, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return t, err
	}
	plain, err := gcm.Open(nil, nonce, ciphertext, []byte(ticketAAD))
	if err != nil {
		return t, errors.New("ticket decrypt failed")
	}
	if err := json.Unmarshal(plain, &t); err != nil {
		return t, errors.New("invalid ticket payload")
	}
	if strings.TrimSpace(t.ID) == "" || strings.TrimSpace(t.Target) == "" || t.MaxUses <= 0 || t.IssuedAt <= 0 || t.ExpiresAt <= 0 || t.ExpiresAt < t.IssuedAt {
		return t, errors.New("invalid ticket claims")
	}
	// basic id sanity (hex)
	if _, err := hex.DecodeString(t.ID); err != nil {
		return t, errors.New("invalid ticket id")
	}
	return t, nil
}

func ticketTargetMatches(ticketTarget, requested string) bool {
	ticketTarget = strings.TrimSpace(ticketTarget)
	requested = strings.TrimSpace(requested)
	if ticketTarget == "" || requested == "" {
		return false
	}
	// exact prefix match (supports URL prefix form)
	if strings.HasPrefix(requested, ticketTarget) {
		return true
	}
	// host/domain match
	rt := normalizeTargetHost(requested)
	tt := normalizeTargetHost(ticketTarget)
	if rt == "" || tt == "" {
		return false
	}
	return rt == tt || strings.HasSuffix(rt, "."+tt)
}

func normalizeTargetHost(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "https://")
	v = strings.TrimPrefix(v, "http://")
	v = strings.Trim(v, "[]")
	if i := strings.IndexAny(v, "/:?"); i >= 0 {
		v = v[:i]
	}
	// strip port
	if h, _, ok := strings.Cut(v, ":"); ok && strings.Count(v, ":") == 1 {
		v = h
	}
	return strings.ToLower(strings.TrimSpace(v))
}

func consumeTicketUse(claims TicketClaims, now time.Time) (int, error) {
	_ = now
	path, err := ticketLedgerPath()
	if err != nil {
		return 0, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return 0, err
	}
	lockPath := path + ".lock"
	lock, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return 0, err
	}
	defer func() { _ = lock.Close() }()
	if err := lockTicketFile(lock); err != nil {
		return 0, err
	}
	defer func() { _ = unlockTicketFile(lock) }()

	led, err := readTicketLedger(path)
	if err != nil {
		return 0, err
	}
	used := led.Uses[claims.ID]
	if used >= claims.MaxUses {
		return 0, fmt.Errorf("ticket uses exhausted (%d/%d)", used, claims.MaxUses)
	}
	used++
	led.Uses[claims.ID] = used
	if err := writeTicketLedger(path, led); err != nil {
		return 0, err
	}
	remaining := claims.MaxUses - used
	return remaining, nil
}

func ticketLedgerPath() (string, error) {
	if v := strings.TrimSpace(os.Getenv("SIFT_TICKET_LEDGER")); v != "" {
		return v, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".sift", "ticket-ledger.json"), nil
}

func readTicketLedger(path string) (ticketLedger, error) {
	led := ticketLedger{Uses: map[string]int{}}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return led, nil
		}
		return led, err
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return led, nil
	}
	if err := json.Unmarshal(b, &led); err != nil {
		// Corruption recovery: preserve bad file for inspection, start fresh ledger.
		bad := path + ".corrupt-" + time.Now().UTC().Format("20060102T150405Z")
		_ = os.Rename(path, bad)
		return ticketLedger{Uses: map[string]int{}}, nil
	}
	if led.Uses == nil {
		led.Uses = map[string]int{}
	}
	return led, nil
}

func writeTicketLedger(path string, led ticketLedger) error {
	b, err := json.MarshalIndent(led, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".ticket-ledger-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	// Best-effort dir sync for durability.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// IsLocalhostTarget reports whether target is localhost/loopback.
func IsLocalhostTarget(target string) bool {
	h := normalizeTargetHost(target)
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

func SetTicketKeysForTest(pub ed25519.PublicKey, aesKey [32]byte) func() {
	oldPub, oldAES := ticketPublicKey, ticketAESKey
	ticketPublicKey = append(ed25519.PublicKey{}, pub...)
	ticketAESKey = aesKey
	return func() { ticketPublicKey = oldPub; ticketAESKey = oldAES }
}
