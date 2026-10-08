package crypto

import (
	"bytes"
	"testing"
)

func TestHashAndRedactKey(t *testing.T) {
	salt := []byte("test-salt")
	h1 := HashKey(salt, "acme_live_1234567890")
	h2 := HashKey(salt, "acme_live_1234567890")
	h3 := HashKey(salt, "acme_live_0987654321")

	if h1 != h2 {
		t.Fatal("expected deterministic HMAC hash")
	}
	if h1 == h3 {
		t.Fatal("expected different keys to produce different hashes")
	}

	redacted := RedactKey("acme_live_", "acme_live_1234567890")
	if redacted != "acme_live_••••7890" {
		t.Fatalf("unexpected redacted preview: %s", redacted)
	}
}

func TestEncryptDecryptAESGCM(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	plaintext := []byte("super-secret-webhook-signing-key")

	ct, err := EncryptAESGCM(key, plaintext)
	if err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}
	if bytes.Equal(ct, plaintext) {
		t.Fatal("ciphertext should not equal plaintext")
	}

	pt, err := DecryptAESGCM(key, ct)
	if err != nil {
		t.Fatalf("decrypt failed: %v", err)
	}
	if !bytes.Equal(pt, plaintext) {
		t.Fatalf("decrypted mismatch: got %q", pt)
	}
}

func TestHashAndVerifyPassword(t *testing.T) {
	hash, err := HashPassword("correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("hash password failed: %v", err)
	}
	if !VerifyPassword("correct-horse-battery-staple", hash) {
		t.Fatal("expected valid password to verify")
	}
	if VerifyPassword("wrong-password", hash) {
		t.Fatal("expected wrong password to fail verification")
	}
	if VerifyPassword("anything", "AAAAAAAAAAAAAAAAAAAAAA==") || VerifyPassword("anything", "AAAAAAAAAAAAAAAAAAAAAA==$") {
		t.Fatal("expected empty/malformed hash to fail verification")
	}
}
