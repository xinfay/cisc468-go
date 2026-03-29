package crypto

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/xinfay/cisc468-go/internal/protocol"
)

// HashFile computes the SHA-256 of all bytes in r and returns lowercase hex.
func HashFile(r io.Reader) (string, error) {
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

// HashBytes computes the SHA-256 of b and returns lowercase hex.
func HashBytes(b []byte) string {
	h := sha256.Sum256(b)
	return fmt.Sprintf("%x", h)
}

// NewManifest creates a Manifest for a local file.
// fileID = HashBytes(plaintextBytes).
func NewManifest(
	filename string,
	plaintextBytes []byte,
	ownerFingerprint string,
) protocol.Manifest {
	hash := HashBytes(plaintextBytes)
	return protocol.Manifest{
		FileID:        hash,
		Filename:      filename,
		Size:          int64(len(plaintextBytes)),
		Timestamp:     time.Now().UTC().Format(time.RFC3339),
		SHA256Hex:     hash,
		OriginalOwner: ownerFingerprint,
	}
}

// CanonicalManifestJSON returns the canonical JSON for signing: sorted keys, no extra whitespace.
func CanonicalManifestJSON(m protocol.Manifest) ([]byte, error) {
	// encoding/json marshals struct fields in declaration order, not alphabetical.
	// Build a map to get sorted keys.
	ordered := map[string]interface{}{
		"file_id":        m.FileID,
		"filename":       m.Filename,
		"original_owner": m.OriginalOwner,
		"sha256_hex":     m.SHA256Hex,
		"size":           m.Size,
		"timestamp":      m.Timestamp,
	}
	return json.Marshal(ordered)
}

// SignManifest signs m with the owner's private key and returns base64 sig.
func SignManifest(m protocol.Manifest, priv ed25519.PrivateKey) (string, error) {
	canonical, err := CanonicalManifestJSON(m)
	if err != nil {
		return "", err
	}
	return Sign(priv, canonical), nil
}

// VerifyManifest verifies the manifest signature.
func VerifyManifest(m protocol.Manifest, sigBase64 string, ownerPub ed25519.PublicKey) error {
	canonical, err := CanonicalManifestJSON(m)
	if err != nil {
		return err
	}
	if !Verify(ownerPub, canonical, sigBase64) {
		return fmt.Errorf("manifest signature verification failed")
	}
	return nil
}

// VerifyFileIntegrity recomputes the SHA-256 of received plaintext and
// compares it to m.SHA256Hex.
func VerifyFileIntegrity(m protocol.Manifest, receivedBytes []byte) error {
	got := HashBytes(receivedBytes)
	if got != m.SHA256Hex {
		return fmt.Errorf("hash mismatch: expected %s, got %s", m.SHA256Hex, got)
	}
	return nil
}
