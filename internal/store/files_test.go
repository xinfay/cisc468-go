package store

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/xinfay/cisc468-go/internal/crypto"
	"github.com/xinfay/cisc468-go/internal/protocol"
)

func makeTestFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAddSharedManifestHash(t *testing.T) {
	dir := t.TempDir()
	content := "hello world test file"
	filePath := makeTestFile(t, dir, "test.txt", content)

	pubKey, privKey, _ := crypto.GenerateIdentityKey()
	ownerFP := crypto.Fingerprint(pubKey)

	fs, err := NewFileStore(dir, testStorageKey)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}

	sf, err := fs.AddShared(filePath, ownerFP, privKey)
	if err != nil {
		t.Fatalf("AddShared: %v", err)
	}

	expectedHash := crypto.HashBytes([]byte(content))
	if sf.Manifest.SHA256Hex != expectedHash {
		t.Fatalf("SHA256 mismatch: got %s, want %s", sf.Manifest.SHA256Hex, expectedHash)
	}
}

func TestGetShared(t *testing.T) {
	dir := t.TempDir()
	filePath := makeTestFile(t, dir, "a.txt", "aaa")

	pubKey, privKey, _ := crypto.GenerateIdentityKey()
	ownerFP := crypto.Fingerprint(pubKey)

	fs, _ := NewFileStore(dir, testStorageKey)
	sf, _ := fs.AddShared(filePath, ownerFP, privKey)

	got, ok := fs.GetShared(sf.FileID)
	if !ok {
		t.Fatal("GetShared returned false")
	}
	if got.Filename != "a.txt" {
		t.Fatalf("unexpected filename: %s", got.Filename)
	}
}

func TestRemoveShared(t *testing.T) {
	dir := t.TempDir()
	filePath := makeTestFile(t, dir, "b.txt", "bbb")

	pubKey, privKey, _ := crypto.GenerateIdentityKey()
	ownerFP := crypto.Fingerprint(pubKey)

	fs, _ := NewFileStore(dir, testStorageKey)
	sf, _ := fs.AddShared(filePath, ownerFP, privKey)

	if err := fs.RemoveShared(sf.FileID); err != nil {
		t.Fatalf("RemoveShared: %v", err)
	}

	_, ok := fs.GetShared(sf.FileID)
	if ok {
		t.Fatal("expected false after RemoveShared")
	}
}

func TestSaveReceivedRoundTrip(t *testing.T) {
	dir := t.TempDir()
	plaintext := []byte("received file content here")

	pubKey, _, _ := crypto.GenerateIdentityKey()
	ownerFP := crypto.Fingerprint(pubKey)

	m := crypto.NewManifest("recv.txt", plaintext, ownerFP)

	fs, _ := NewFileStore(dir, testStorageKey)
	if err := fs.SaveReceived(plaintext, m, "fakesig", true); err != nil {
		t.Fatalf("SaveReceived: %v", err)
	}

	got, cf, err := fs.GetReceived(m.FileID)
	if err != nil {
		t.Fatalf("GetReceived: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatal("plaintext mismatch after round-trip")
	}
	if cf.Filename != "recv.txt" {
		t.Fatalf("unexpected filename: %s", cf.Filename)
	}
}

func TestSaveReceivedTamperedHash(t *testing.T) {
	dir := t.TempDir()
	plaintext := []byte("original content")

	pubKey, _, _ := crypto.GenerateIdentityKey()
	ownerFP := crypto.Fingerprint(pubKey)

	m := crypto.NewManifest("tampered.txt", plaintext, ownerFP)
	m.SHA256Hex = "0000000000000000000000000000000000000000000000000000000000000000"

	fs, _ := NewFileStore(dir, testStorageKey)
	err := fs.SaveReceived(plaintext, m, "fakesig", true)
	if err == nil {
		t.Fatal("expected error for tampered SHA256")
	}
}

func TestGetReceivedWrongKey(t *testing.T) {
	dir := t.TempDir()
	plaintext := []byte("secret data")

	pubKey, _, _ := crypto.GenerateIdentityKey()
	ownerFP := crypto.Fingerprint(pubKey)

	m := crypto.NewManifest("secret.txt", plaintext, ownerFP)

	fs, _ := NewFileStore(dir, testStorageKey)
	fs.SaveReceived(plaintext, m, "fakesig", true)

	wrongKey := bytes.Repeat([]byte{0xCD}, 32)
	fs2, _ := NewFileStore(dir, wrongKey)
	_, _, err := fs2.GetReceived(m.FileID)
	if err == nil {
		t.Fatal("expected error with wrong key")
	}
}

func TestListAllCombined(t *testing.T) {
	dir := t.TempDir()
	filePath := makeTestFile(t, dir, "shared.txt", "shared content")

	pubKey, privKey, _ := crypto.GenerateIdentityKey()
	ownerFP := crypto.Fingerprint(pubKey)

	fs, _ := NewFileStore(dir, testStorageKey)
	fs.AddShared(filePath, ownerFP, privKey)

	recvData := []byte("cached content")
	recvManifest := crypto.NewManifest("cached.txt", recvData, ownerFP)
	fs.SaveReceived(recvData, recvManifest, "sig", true)

	entries := fs.ListAll(ownerFP)
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(entries))
	}

	var sharedCount, cachedCount int
	for _, e := range entries {
		if e.Cached {
			cachedCount++
		} else {
			sharedCount++
		}
	}
	if sharedCount != 1 || cachedCount != 1 {
		t.Fatalf("expected 1 shared + 1 cached, got shared=%d cached=%d", sharedCount, cachedCount)
	}

	// Verify protocol.FileEntry is used (compile-time check).
	var _ protocol.FileEntry = entries[0]
}
