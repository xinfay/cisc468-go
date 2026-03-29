package crypto

import (
	"strings"
	"testing"

	"github.com/xinfay/cisc468-go/internal/protocol"
)

// 1. HashBytes of empty input matches known SHA-256 test vector.
func TestHashBytesEmptyVector(t *testing.T) {
	expected := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	got := HashBytes([]byte{})
	if got != expected {
		t.Fatalf("expected %s, got %s", expected, got)
	}
}

// 2. NewManifest: FileID equals HashBytes of the same bytes.
func TestNewManifestFileID(t *testing.T) {
	data := []byte("test file contents")
	m := NewManifest("test.txt", data, "aabbccdd")
	expected := HashBytes(data)
	if m.FileID != expected {
		t.Fatalf("FileID %q != HashBytes %q", m.FileID, expected)
	}
}

// 3. SignManifest + VerifyManifest round-trip returns nil error.
func TestSignVerifyManifestRoundTrip(t *testing.T) {
	pub, priv, _ := GenerateIdentityKey()
	m := protocol.Manifest{
		FileID:        "abc123",
		Filename:      "test.txt",
		Size:          42,
		Timestamp:     "2024-01-01T00:00:00Z",
		SHA256Hex:     "deadbeef",
		OriginalOwner: "fp123",
	}
	sig, err := SignManifest(m, priv)
	if err != nil {
		t.Fatalf("SignManifest: %v", err)
	}
	if err := VerifyManifest(m, sig, pub); err != nil {
		t.Fatalf("VerifyManifest: %v", err)
	}
}

// 4. VerifyManifest with tampered SHA256Hex field returns non-nil error.
func TestVerifyManifestTamperedHash(t *testing.T) {
	pub, priv, _ := GenerateIdentityKey()
	m := protocol.Manifest{
		FileID:        "abc123",
		Filename:      "test.txt",
		Size:          42,
		Timestamp:     "2024-01-01T00:00:00Z",
		SHA256Hex:     "deadbeef",
		OriginalOwner: "fp123",
	}
	sig, _ := SignManifest(m, priv)
	m.SHA256Hex = "00000000" // tamper
	if err := VerifyManifest(m, sig, pub); err == nil {
		t.Fatal("expected error for tampered SHA256Hex, got nil")
	}
}

// 5. VerifyManifest with a different signer key returns non-nil error.
func TestVerifyManifestWrongKey(t *testing.T) {
	_, priv, _ := GenerateIdentityKey()
	pub2, _, _ := GenerateIdentityKey()
	m := protocol.Manifest{
		FileID:        "abc123",
		Filename:      "test.txt",
		Size:          42,
		Timestamp:     "2024-01-01T00:00:00Z",
		SHA256Hex:     "deadbeef",
		OriginalOwner: "fp123",
	}
	sig, _ := SignManifest(m, priv)
	if err := VerifyManifest(m, sig, pub2); err == nil {
		t.Fatal("expected error for wrong signer key, got nil")
	}
}

// 6. VerifyFileIntegrity: matching hash returns nil.
func TestVerifyFileIntegrityMatch(t *testing.T) {
	data := []byte("file content")
	m := NewManifest("f.txt", data, "fp")
	if err := VerifyFileIntegrity(m, data); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

// 7. VerifyFileIntegrity: one-byte-different file returns error with both hex values.
func TestVerifyFileIntegrityMismatch(t *testing.T) {
	data := []byte("file content")
	m := NewManifest("f.txt", data, "fp")
	tampered := make([]byte, len(data))
	copy(tampered, data)
	tampered[0] ^= 0xFF
	err := VerifyFileIntegrity(m, tampered)
	if err == nil {
		t.Fatal("expected error for mismatched file, got nil")
	}
	msg := err.Error()
	if !strings.Contains(msg, m.SHA256Hex) {
		t.Fatalf("error message missing expected hash %q: %s", m.SHA256Hex, msg)
	}
	gotHash := HashBytes(tampered)
	if !strings.Contains(msg, gotHash) {
		t.Fatalf("error message missing received hash %q: %s", gotHash, msg)
	}
}
