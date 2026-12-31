package unit

import (
	"testing"

	"github.com/authsec-ai/authsec/utils"
)

// ── Encrypt / Decrypt ─────────────────────────────────────────────────────────

func TestEncryptDecrypt_RoundTrip(t *testing.T) {
	original := "secret message"
	ciphertext, err := utils.Encrypt(original)
	if err != nil {
		t.Fatalf("Encrypt error: %v", err)
	}
	plaintext, err := utils.Decrypt(ciphertext)
	if err != nil {
		t.Fatalf("Decrypt error: %v", err)
	}
	if plaintext != original {
		t.Errorf("round-trip: got %q, want %q", plaintext, original)
	}
}

func TestEncrypt_DifferentCiphertextEachCall(t *testing.T) {
	// AES-GCM uses a random nonce — same input must not produce same ciphertext
	c1, _ := utils.Encrypt("hello")
	c2, _ := utils.Encrypt("hello")
	if c1 == c2 {
		t.Error("Encrypt: same input should produce different ciphertext (random nonce)")
	}
}

func TestDecrypt_TamperedCiphertextFails(t *testing.T) {
	ciphertext, _ := utils.Encrypt("original")
	// Flip a character in the ciphertext to simulate tampering
	tampered := ciphertext[:len(ciphertext)-4] + "XXXX"
	_, err := utils.Decrypt(tampered)
	if err == nil {
		t.Error("Decrypt: tampered ciphertext should fail authentication")
	}
}
