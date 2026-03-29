package crypto

import (
	"strings"
	"testing"
)

// 1. GenerateIdentityKey returns a non-nil key pair with no error.
func TestGenerateIdentityKey(t *testing.T) {
	pub, priv, err := GenerateIdentityKey()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pub == nil || priv == nil {
		t.Fatal("got nil key(s)")
	}
}

// 2. Fingerprint returns exactly 64 lowercase hex characters.
func TestFingerprint(t *testing.T) {
	pub, _, _ := GenerateIdentityKey()
	fp := Fingerprint(pub)
	if len(fp) != 64 {
		t.Fatalf("expected 64 chars, got %d: %q", len(fp), fp)
	}
	for _, c := range fp {
		if !strings.ContainsRune("0123456789abcdef", c) {
			t.Fatalf("non-hex character %q in fingerprint", c)
		}
	}
}

// 3. Sign + Verify round-trip: Verify returns true.
func TestSignVerifyRoundTrip(t *testing.T) {
	pub, priv, _ := GenerateIdentityKey()
	msg := []byte("hello world")
	sig := Sign(priv, msg)
	if !Verify(pub, msg, sig) {
		t.Fatal("Verify returned false for valid signature")
	}
}

// 4. Verify with a different key returns false.
func TestVerifyWrongKey(t *testing.T) {
	_, priv, _ := GenerateIdentityKey()
	pub2, _, _ := GenerateIdentityKey()
	msg := []byte("hello world")
	sig := Sign(priv, msg)
	if Verify(pub2, msg, sig) {
		t.Fatal("Verify returned true for wrong key")
	}
}

// 5. Verify with a one-byte-tampered message returns false.
func TestVerifyTamperedMessage(t *testing.T) {
	pub, priv, _ := GenerateIdentityKey()
	msg := []byte("hello world")
	sig := Sign(priv, msg)
	tampered := make([]byte, len(msg))
	copy(tampered, msg)
	tampered[0] ^= 0xFF
	if Verify(pub, tampered, sig) {
		t.Fatal("Verify returned true for tampered message")
	}
}

// 6. PubKeyToBase64 + PubKeyFromBase64 round-trip returns equal key bytes.
func TestPubKeyBase64RoundTrip(t *testing.T) {
	pub, _, _ := GenerateIdentityKey()
	encoded := PubKeyToBase64(pub)
	decoded, err := PubKeyFromBase64(encoded)
	if err != nil {
		t.Fatalf("PubKeyFromBase64: %v", err)
	}
	if !pub.Equal(decoded) {
		t.Fatal("decoded key does not equal original")
	}
}
