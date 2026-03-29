package store

import (
	"bytes"
	"testing"
	"time"

	"github.com/xinfay/cisc468-go/internal/crypto"
)

var testStorageKey = bytes.Repeat([]byte{0xAB}, 32)

func TestContactStoreEmptyDir(t *testing.T) {
	dir := t.TempDir()
	cs, err := NewContactStore(dir, testStorageKey)
	if err != nil {
		t.Fatalf("NewContactStore: %v", err)
	}
	if len(cs.All()) != 0 {
		t.Fatal("expected empty store")
	}
}

func TestContactStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	cs, err := NewContactStore(dir, testStorageKey)
	if err != nil {
		t.Fatalf("NewContactStore: %v", err)
	}

	pub, _, _ := crypto.GenerateIdentityKey()
	fp := crypto.Fingerprint(pub)

	c := Contact{
		Fingerprint: fp,
		PubKey:      crypto.PubKeyToBase64(pub),
		Name:        "alice",
		Verified:    true,
		AddedAt:     time.Now().UTC().Truncate(time.Second),
	}
	if err := cs.Add(c); err != nil {
		t.Fatalf("Add: %v", err)
	}

	// Reload from disk.
	cs2, err := NewContactStore(dir, testStorageKey)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	got, ok := cs2.Get(fp)
	if !ok {
		t.Fatal("contact not found after reload")
	}
	if got.Name != "alice" || !got.Verified {
		t.Fatalf("unexpected contact: %+v", got)
	}
}

func TestContactStoreGetUnknown(t *testing.T) {
	dir := t.TempDir()
	cs, _ := NewContactStore(dir, testStorageKey)
	_, ok := cs.Get("0000000000000000000000000000000000000000000000000000000000000000")
	if ok {
		t.Fatal("expected false for unknown fingerprint")
	}
}

func TestContactStoreIsTrusted(t *testing.T) {
	dir := t.TempDir()
	cs, _ := NewContactStore(dir, testStorageKey)

	pub, _, _ := crypto.GenerateIdentityKey()
	fp := crypto.Fingerprint(pub)

	cs.Add(Contact{
		Fingerprint: fp,
		PubKey:      crypto.PubKeyToBase64(pub),
		Name:        "bob",
		Verified:    false,
		AddedAt:     time.Now().UTC(),
	})

	if cs.IsTrusted(fp) {
		t.Fatal("should not be trusted before SetVerified")
	}

	if err := cs.SetVerified(fp); err != nil {
		t.Fatalf("SetVerified: %v", err)
	}

	if !cs.IsTrusted(fp) {
		t.Fatal("should be trusted after SetVerified")
	}
}

func TestContactStoreRequiresReverification(t *testing.T) {
	dir := t.TempDir()
	cs, _ := NewContactStore(dir, testStorageKey)

	pub, _, _ := crypto.GenerateIdentityKey()
	fp := crypto.Fingerprint(pub)

	cs.Add(Contact{
		Fingerprint: fp,
		PubKey:      crypto.PubKeyToBase64(pub),
		Name:        "charlie",
		Verified:    true,
		AddedAt:     time.Now().UTC(),
	})

	if err := cs.SetRequiresReverification(fp); err != nil {
		t.Fatalf("SetRequiresReverification: %v", err)
	}

	// Reload from disk and check flag.
	cs2, _ := NewContactStore(dir, testStorageKey)
	got, _ := cs2.Get(fp)
	if !got.RequiresReverification {
		t.Fatal("RequiresReverification not persisted")
	}
}

func TestContactStoreWrongKey(t *testing.T) {
	dir := t.TempDir()
	cs, _ := NewContactStore(dir, testStorageKey)

	pub, _, _ := crypto.GenerateIdentityKey()
	fp := crypto.Fingerprint(pub)

	cs.Add(Contact{
		Fingerprint: fp,
		PubKey:      crypto.PubKeyToBase64(pub),
		Name:        "dave",
		AddedAt:     time.Now().UTC(),
	})

	wrongKey := bytes.Repeat([]byte{0xCD}, 32)
	_, err := NewContactStore(dir, wrongKey)
	if err == nil {
		t.Fatal("expected error when loading with wrong key")
	}
}
