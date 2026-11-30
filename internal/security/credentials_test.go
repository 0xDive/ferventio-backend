package security

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"strings"
	"testing"
)

func TestCredentialPrimitives(t *testing.T) {
	const secret = "abc"
	const digest = "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0"
	if got := HashSecret(secret); got != digest {
		t.Fatalf("HashSecret = %q, want %q", got, digest)
	}
	if !EqualHash(digest, HashSecret(secret)) || EqualHash(digest, HashSecret("different")) || EqualHash("", "") {
		t.Fatal("hash comparison contract violated")
	}
	if !EqualSecret(secret, secret) || EqualSecret(secret, "abd") || EqualSecret(secret, "") || EqualSecret("", "") {
		t.Fatal("secret comparison contract violated")
	}
	token, err := RandomToken("fs_", 32)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(token, "fs_") {
		t.Fatal("token prefix missing")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(token, "fs_"))
	if err != nil || len(decoded) != 32 {
		t.Fatalf("invalid token encoding or size: %v", err)
	}
	if _, err := RandomToken("fs_", 0); err == nil {
		t.Fatal("zero-length token accepted")
	}
}

func TestAuthValuePurposeBoundRoundTrip(t *testing.T) {
	block, err := aes.NewCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	value, err := Seal(aead, "credential:access", "test-token")
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open(aead, "credential:access", value)
	if err != nil || got != "test-token" {
		t.Fatalf("round-trip failed: %v", err)
	}
	if _, err := Open(aead, "credential:refresh", value); err == nil {
		t.Fatal("ciphertext accepted under a different purpose")
	}
}
