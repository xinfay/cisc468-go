package crypto

import (
	"bytes"
	"testing"
)

// 1. DeriveKey: same passphrase + same salt returns identical 32-byte key.
func TestDeriveKeySameSalt(t *testing.T) {
	pass := []byte("mysecretpassword")
	salt := []byte("abcdefghijklmnopqrstuvwxyz123456") // 32 bytes
	k1 := DeriveKey(pass, salt)
	k2 := DeriveKey(pass, salt)
	if len(k1) != 32 {
		t.Fatalf("expected 32-byte key, got %d", len(k1))
	}
	if !bytes.Equal(k1, k2) {
		t.Fatal("DeriveKey is not deterministic")
	}
}

// 2. DeriveKey: different passphrase, same salt returns different key.
func TestDeriveKeyDifferentPassphrase(t *testing.T) {
	salt := []byte("abcdefghijklmnopqrstuvwxyz123456")
	k1 := DeriveKey([]byte("password1"), salt)
	k2 := DeriveKey([]byte("password2"), salt)
	if bytes.Equal(k1, k2) {
		t.Fatal("different passphrases produced the same key")
	}
}

// 3. DeriveKey: same passphrase, different salt returns different key.
func TestDeriveKeyDifferentSalt(t *testing.T) {
	pass := []byte("mysecretpassword")
	k1 := DeriveKey(pass, []byte("salt1111111111111111111111111111"))
	k2 := DeriveKey(pass, []byte("salt2222222222222222222222222222"))
	if bytes.Equal(k1, k2) {
		t.Fatal("different salts produced the same key")
	}
}

// 4. Encrypt + Decrypt round-trip returns original plaintext.
func TestEncryptDecryptRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	plaintext := []byte("the quick brown fox")
	ct, err := Encrypt(key, plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	got, err := Decrypt(key, ct)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatal("round-trip mismatch")
	}
}

// 5. Decrypt with wrong key returns non-nil error.
func TestDecryptWrongKey(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	wrongKey := bytes.Repeat([]byte{0x99}, 32)
	ct, _ := Encrypt(key, []byte("secret"))
	_, err := Decrypt(wrongKey, ct)
	if err == nil {
		t.Fatal("expected error for wrong key, got nil")
	}
}

// 6. Decrypt with last byte flipped returns non-nil error (GCM tag mismatch).
func TestDecryptFlippedByte(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	ct, _ := Encrypt(key, []byte("secret"))
	ct[len(ct)-1] ^= 0xFF
	_, err := Decrypt(key, ct)
	if err == nil {
		t.Fatal("expected error for tampered ciphertext, got nil")
	}
}

// 7. Decrypt on data shorter than 12 bytes returns non-nil error.
func TestDecryptTooShort(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	_, err := Decrypt(key, []byte{0x01, 0x02, 0x03})
	if err == nil {
		t.Fatal("expected error for too-short data, got nil")
	}
}
