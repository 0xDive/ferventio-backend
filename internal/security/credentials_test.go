package security

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/0xDive/ferventio-backend/internal/domain"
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
	aead, err := NewAESGCM(make([]byte, 32))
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

func TestOpenRejectsMalformedEncryptedValues(t *testing.T) {
	aead, err := NewAESGCM(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewAESGCM(make([]byte, 31)); err == nil {
		t.Fatal("invalid AES key accepted")
	}
	value, err := Seal(aead, "credential:access", "test-token")
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	cases := map[string]domain.EncryptedValue{
		"empty nonce":      {Ciphertext: value.Ciphertext},
		"invalid base64":   {Nonce: "!", Ciphertext: value.Ciphertext},
		"short nonce":      {Nonce: encode(make([]byte, aead.NonceSize()-1)), Ciphertext: value.Ciphertext},
		"long nonce":       {Nonce: encode(make([]byte, aead.NonceSize()+1)), Ciphertext: value.Ciphertext},
		"bad ciphertext":   {Nonce: value.Nonce, Ciphertext: "!"},
		"short ciphertext": {Nonce: value.Nonce, Ciphertext: encode([]byte{0})},
	}
	for name, encrypted := range cases {
		t.Run(name, func(t *testing.T) {
			if plaintext, err := Open(aead, "credential:access", encrypted); err == nil || plaintext != "" {
				t.Fatal("malformed encrypted value was accepted")
			}
		})
	}
}
