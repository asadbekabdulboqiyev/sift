package main

// cmd_signer_cli_test.go — CLI wiring of the enterprise signer flags.

import (
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

func writeSignerKey(t *testing.T) (path, pubHex string) {
	t.Helper()
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	path = filepath.Join(t.TempDir(), "signer.pem")
	if err := attest.SaveKeypairPEM(kp, path); err != nil {
		t.Fatalf("SaveKeypairPEM: %v", err)
	}
	return path, hex.EncodeToString(kp.Public)
}

func TestCLIKeygenSignerPrintsKey(t *testing.T) {
	path, pubHex := writeSignerKey(t)
	res := runCLIInProcess(t, "keygen", "--signer", "file://"+path)
	if res.code != 0 {
		t.Fatalf("keygen --signer exit = %d\nstderr:\n%s", res.code, res.stderr)
	}
	if !strings.Contains(res.stdout, "public key: "+pubHex) {
		t.Fatalf("stdout does not carry the public key:\n%s", res.stdout)
	}
	if !strings.Contains(res.stdout, "key id: "+pubHex) {
		t.Fatalf("stdout does not carry the key id:\n%s", res.stdout)
	}
	// No key file is written on the --signer path.
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("--signer wrote %d files, want only the input key", len(entries))
	}
}

func TestCLIKeygenSignerFailsClosed(t *testing.T) {
	t.Setenv("VAULT_ADDR", "")
	res := runCLIInProcess(t, "keygen", "--signer", "vault://transit/sift-signing")
	if res.code == 0 {
		t.Fatalf("keygen --signer without Vault exited 0\nstdout:\n%s", res.stdout)
	}
	if res.stdout != "" {
		t.Fatalf("failed keygen printed a key:\n%s", res.stdout)
	}

	res = runCLIInProcess(t, "keygen", "--signer", "hsmsecret://x")
	if res.code == 0 {
		t.Fatal("unknown signer scheme exited 0")
	}
}

func TestCLIKeygenSignerKeepsLocalDefault(t *testing.T) {
	// Without --signer, keygen still writes a local PEM (backward compatible).
	out := filepath.Join(t.TempDir(), "local.pem")
	res := runCLIInProcess(t, "keygen", "--out", out)
	if res.code != 0 {
		t.Fatalf("keygen exit = %d\nstderr:\n%s", res.code, res.stderr)
	}
	kp, err := attest.LoadKeypairPEM(out)
	if err != nil {
		t.Fatalf("LoadKeypairPEM: %v", err)
	}
	if len(kp.Private) != ed25519.PrivateKeySize {
		t.Fatalf("private key size = %d", len(kp.Private))
	}
	if !strings.Contains(res.stdout, "public key: "+hex.EncodeToString(kp.Public)) {
		t.Fatalf("stdout does not carry the generated public key:\n%s", res.stdout)
	}
}
