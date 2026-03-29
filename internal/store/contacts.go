package store

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/xinfay/cisc468-go/internal/crypto"
)

// Contact represents a trusted peer in the contact list.
type Contact struct {
	Fingerprint            string    `json:"fingerprint"`
	PubKey                 string    `json:"pubkey"`
	Name                   string    `json:"name"`
	Verified               bool      `json:"verified"`
	AddedAt                time.Time `json:"added_at"`
	RequiresReverification bool      `json:"requires_reverification"`
}

// ContactStore manages the encrypted contact list on disk.
type ContactStore struct {
	dataDir    string
	storageKey []byte
	contacts   map[string]Contact
	mu         sync.RWMutex
}

// NewContactStore loads (or creates) the encrypted contact store.
func NewContactStore(dataDir string, storageKey []byte) (*ContactStore, error) {
	cs := &ContactStore{
		dataDir:    dataDir,
		storageKey: storageKey,
		contacts:   make(map[string]Contact),
	}

	encPath := filepath.Join(dataDir, "contacts.json.enc")
	metaPath := filepath.Join(dataDir, "contacts.json.meta")

	if _, err := os.Stat(encPath); os.IsNotExist(err) {
		// No existing store — start empty.
		return cs, nil
	}

	// Load existing encrypted store.
	encData, err := os.ReadFile(encPath)
	if err != nil {
		return nil, fmt.Errorf("read contacts.json.enc: %w", err)
	}
	metaData, err := os.ReadFile(metaPath)
	if err != nil {
		return nil, fmt.Errorf("read contacts.json.meta: %w", err)
	}

	var meta struct {
		Nonce string `json:"nonce"`
	}
	if err := json.Unmarshal(metaData, &meta); err != nil {
		return nil, fmt.Errorf("unmarshal meta: %w", err)
	}
	nonce, err := base64.StdEncoding.DecodeString(meta.Nonce)
	if err != nil {
		return nil, fmt.Errorf("decode nonce: %w", err)
	}

	// Reconstruct nonce || ciphertext for crypto.Decrypt.
	combined := append(nonce, encData...)
	plaintext, err := crypto.Decrypt(storageKey, combined)
	if err != nil {
		return nil, fmt.Errorf("decrypt contacts: %w", err)
	}

	if err := json.Unmarshal(plaintext, &cs.contacts); err != nil {
		return nil, fmt.Errorf("unmarshal contacts: %w", err)
	}
	return cs, nil
}

// Get returns a contact by fingerprint.
func (cs *ContactStore) Get(fingerprint string) (Contact, bool) {
	cs.mu.RLock()
	defer cs.mu.RUnlock()
	c, ok := cs.contacts[fingerprint]
	return c, ok
}

// LookupPubKey implements network.ContactReader.
func (cs *ContactStore) LookupPubKey(fingerprint string) (ed25519.PublicKey, bool) {
	cs.mu.RLock()
	defer cs.mu.RUnlock()
	c, ok := cs.contacts[fingerprint]
	if !ok {
		return nil, false
	}
	pub, err := crypto.PubKeyFromBase64(c.PubKey)
	if err != nil {
		return nil, false
	}
	return pub, true
}

// Add inserts or updates a contact and persists to disk.
func (cs *ContactStore) Add(c Contact) error {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	cs.contacts[c.Fingerprint] = c
	return cs.saveLocked()
}

// SetVerified marks a contact verified and persists.
func (cs *ContactStore) SetVerified(fingerprint string) error {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	c, ok := cs.contacts[fingerprint]
	if !ok {
		return fmt.Errorf("contact %s not found", fingerprint)
	}
	c.Verified = true
	cs.contacts[fingerprint] = c
	return cs.saveLocked()
}

// SetRequiresReverification sets the flag and persists.
func (cs *ContactStore) SetRequiresReverification(fingerprint string) error {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	c, ok := cs.contacts[fingerprint]
	if !ok {
		return fmt.Errorf("contact %s not found", fingerprint)
	}
	c.RequiresReverification = true
	cs.contacts[fingerprint] = c
	return cs.saveLocked()
}

// All returns a snapshot of all contacts.
func (cs *ContactStore) All() []Contact {
	cs.mu.RLock()
	defer cs.mu.RUnlock()
	out := make([]Contact, 0, len(cs.contacts))
	for _, c := range cs.contacts {
		out = append(out, c)
	}
	return out
}

// IsTrusted returns true if the fingerprint is in the store with Verified=true.
func (cs *ContactStore) IsTrusted(fingerprint string) bool {
	cs.mu.RLock()
	defer cs.mu.RUnlock()
	c, ok := cs.contacts[fingerprint]
	return ok && c.Verified
}

// saveLocked encrypts and persists the contacts to disk. Caller must hold mu.
func (cs *ContactStore) saveLocked() error {
	plaintext, err := json.Marshal(cs.contacts)
	if err != nil {
		return fmt.Errorf("marshal contacts: %w", err)
	}

	combined, err := crypto.Encrypt(cs.storageKey, plaintext)
	if err != nil {
		return fmt.Errorf("encrypt contacts: %w", err)
	}

	// Split: first 12 bytes = nonce, rest = ciphertext.
	nonce := combined[:12]
	ciphertext := combined[12:]

	encPath := filepath.Join(cs.dataDir, "contacts.json.enc")
	metaPath := filepath.Join(cs.dataDir, "contacts.json.meta")

	if err := os.WriteFile(encPath, ciphertext, 0600); err != nil {
		return fmt.Errorf("write contacts.json.enc: %w", err)
	}

	meta := struct {
		Nonce string `json:"nonce"`
	}{
		Nonce: base64.StdEncoding.EncodeToString(nonce),
	}
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return fmt.Errorf("marshal meta: %w", err)
	}
	if err := os.WriteFile(metaPath, metaJSON, 0600); err != nil {
		return fmt.Errorf("write contacts.json.meta: %w", err)
	}
	return nil
}
