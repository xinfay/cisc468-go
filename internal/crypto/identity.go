package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
)

// GenerateIdentityKey creates a new ed25519 key pair.
func GenerateIdentityKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// Fingerprint returns hex( sha256( rawPublicKeyBytes ) ) — 64 lowercase hex chars.
func Fingerprint(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return fmt.Sprintf("%x", h)
}

// Sign signs msg with priv and returns the base64-encoded signature.
func Sign(priv ed25519.PrivateKey, msg []byte) string {
	sig := ed25519.Sign(priv, msg)
	return base64.StdEncoding.EncodeToString(sig)
}

// Verify verifies a base64-encoded signature against msg using pub.
// Returns false (not an error) on invalid signatures.
func Verify(pub ed25519.PublicKey, msg []byte, sigBase64 string) bool {
	sig, err := base64.StdEncoding.DecodeString(sigBase64)
	if err != nil {
		return false
	}
	return ed25519.Verify(pub, msg, sig)
}

// PubKeyToBase64 encodes a public key for transmission in JSON.
func PubKeyToBase64(pub ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub)
}

// PubKeyFromBase64 decodes a public key received in JSON.
func PubKeyFromBase64(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid public key length: %d", len(b))
	}
	return ed25519.PublicKey(b), nil
}
