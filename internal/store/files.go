package store

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/xinfay/cisc468-go/internal/crypto"
	"github.com/xinfay/cisc468-go/internal/protocol"
)

// SharedFile is an entry in the share index.
type SharedFile struct {
	FileID      string            `json:"file_id"`
	Path        string            `json:"path"`
	Filename    string            `json:"filename"`
	Size        int64             `json:"size"`
	Manifest    protocol.Manifest `json:"manifest"`
	ManifestSig string            `json:"manifest_sig"`
}

// CachedFile is metadata for a received file stored on disk.
type CachedFile struct {
	FileID        string `json:"file_id"`
	Filename      string `json:"filename"`
	Size          int64  `json:"size"`
	SHA256Hex     string `json:"sha256_hex"`
	Timestamp     string `json:"timestamp"`
	OriginalOwner string `json:"original_owner"`
	ManifestSig   string `json:"manifest_sig"`
	Cached        bool   `json:"cached"`
}

// FileStore manages the share index and received files.
type FileStore struct {
	dataDir    string
	storageKey []byte
	shareIndex map[string]SharedFile
	mu         sync.RWMutex
}

// NewFileStore loads the share index from disk (creates if absent).
func NewFileStore(dataDir string, storageKey []byte) (*FileStore, error) {
	fs := &FileStore{
		dataDir:    dataDir,
		storageKey: storageKey,
		shareIndex: make(map[string]SharedFile),
	}

	indexPath := filepath.Join(dataDir, "share_index.json")
	data, err := os.ReadFile(indexPath)
	if os.IsNotExist(err) {
		return fs, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read share_index.json: %w", err)
	}

	if err := json.Unmarshal(data, &fs.shareIndex); err != nil {
		return nil, fmt.Errorf("unmarshal share_index: %w", err)
	}
	return fs, nil
}

// AddShared adds a file to the share index.
func (fs *FileStore) AddShared(path string, ownerFP string, ownerPriv ed25519.PrivateKey) (SharedFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return SharedFile{}, fmt.Errorf("read file: %w", err)
	}

	filename := filepath.Base(path)
	manifest := crypto.NewManifest(filename, data, ownerFP)
	sig, err := crypto.SignManifest(manifest, ownerPriv)
	if err != nil {
		return SharedFile{}, fmt.Errorf("sign manifest: %w", err)
	}

	absPath, err := filepath.Abs(path)
	if err != nil {
		absPath = path
	}

	sf := SharedFile{
		FileID:      manifest.FileID,
		Path:        absPath,
		Filename:    filename,
		Size:        int64(len(data)),
		Manifest:    manifest,
		ManifestSig: sig,
	}

	fs.mu.Lock()
	fs.shareIndex[sf.FileID] = sf
	err = fs.saveIndexLocked()
	fs.mu.Unlock()

	if err != nil {
		return SharedFile{}, err
	}
	return sf, nil
}

// RemoveShared removes a file from the share index.
func (fs *FileStore) RemoveShared(fileID string) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	delete(fs.shareIndex, fileID)
	return fs.saveIndexLocked()
}

// GetShared returns a SharedFile by file_id.
func (fs *FileStore) GetShared(fileID string) (SharedFile, bool) {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	sf, ok := fs.shareIndex[fileID]
	return sf, ok
}

// ListShared returns all entries in the share index.
func (fs *FileStore) ListShared() []SharedFile {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	out := make([]SharedFile, 0, len(fs.shareIndex))
	for _, sf := range fs.shareIndex {
		out = append(out, sf)
	}
	return out
}

// ListAll returns shared + cached files combined as protocol.FileEntry slices.
func (fs *FileStore) ListAll(localFP string) []protocol.FileEntry {
	fs.mu.RLock()
	shared := make([]SharedFile, 0, len(fs.shareIndex))
	for _, sf := range fs.shareIndex {
		shared = append(shared, sf)
	}
	fs.mu.RUnlock()

	var entries []protocol.FileEntry

	for _, sf := range shared {
		entries = append(entries, protocol.FileEntry{
			FileID:            sf.FileID,
			Filename:          sf.Filename,
			Size:              sf.Size,
			Cached:            false,
			OriginalOwner:     localFP,
			ManifestAvailable: true,
		})
	}

	cached, _ := fs.ListReceived()
	for _, cf := range cached {
		entries = append(entries, protocol.FileEntry{
			FileID:            cf.FileID,
			Filename:          cf.Filename,
			Size:              cf.Size,
			Cached:            true,
			OriginalOwner:     cf.OriginalOwner,
			ManifestAvailable: true,
		})
	}

	return entries
}

// SaveReceived encrypts plaintext and writes .enc + .meta files.
func (fs *FileStore) SaveReceived(
	plaintext []byte,
	m protocol.Manifest,
	manifestSig string,
	cached bool,
) error {
	// Verify integrity first.
	if err := crypto.VerifyFileIntegrity(m, plaintext); err != nil {
		return fmt.Errorf("integrity check: %w", err)
	}

	filesDir := filepath.Join(fs.dataDir, "files")
	if err := os.MkdirAll(filesDir, 0700); err != nil {
		return fmt.Errorf("mkdir files: %w", err)
	}

	combined, err := crypto.Encrypt(fs.storageKey, plaintext)
	if err != nil {
		return fmt.Errorf("encrypt: %w", err)
	}

	nonce := combined[:12]
	ciphertext := combined[12:]

	encPath := filepath.Join(filesDir, m.FileID+".enc")
	metaPath := filepath.Join(filesDir, m.FileID+".meta")

	if err := os.WriteFile(encPath, ciphertext, 0600); err != nil {
		return fmt.Errorf("write .enc: %w", err)
	}

	meta := CachedFile{
		FileID:        m.FileID,
		Filename:      m.Filename,
		Size:          m.Size,
		SHA256Hex:     m.SHA256Hex,
		Timestamp:     m.Timestamp,
		OriginalOwner: m.OriginalOwner,
		ManifestSig:   manifestSig,
		Cached:        cached,
	}

	type metaOnDisk struct {
		Nonce string `json:"nonce"`
		CachedFile
	}
	md := metaOnDisk{
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		CachedFile: meta,
	}

	metaJSON, err := json.Marshal(md)
	if err != nil {
		return fmt.Errorf("marshal meta: %w", err)
	}
	if err := os.WriteFile(metaPath, metaJSON, 0600); err != nil {
		return fmt.Errorf("write .meta: %w", err)
	}
	return nil
}

// GetReceived decrypts and returns a received file's plaintext bytes.
func (fs *FileStore) GetReceived(fileID string) ([]byte, CachedFile, error) {
	filesDir := filepath.Join(fs.dataDir, "files")
	encPath := filepath.Join(filesDir, fileID+".enc")
	metaPath := filepath.Join(filesDir, fileID+".meta")

	metaData, err := os.ReadFile(metaPath)
	if err != nil {
		return nil, CachedFile{}, fmt.Errorf("read .meta: %w", err)
	}

	type metaOnDisk struct {
		Nonce string `json:"nonce"`
		CachedFile
	}
	var md metaOnDisk
	if err := json.Unmarshal(metaData, &md); err != nil {
		return nil, CachedFile{}, fmt.Errorf("unmarshal meta: %w", err)
	}

	nonce, err := base64.StdEncoding.DecodeString(md.Nonce)
	if err != nil {
		return nil, CachedFile{}, fmt.Errorf("decode nonce: %w", err)
	}

	encData, err := os.ReadFile(encPath)
	if err != nil {
		return nil, CachedFile{}, fmt.Errorf("read .enc: %w", err)
	}

	combined := append(nonce, encData...)
	plaintext, err := crypto.Decrypt(fs.storageKey, combined)
	if err != nil {
		return nil, CachedFile{}, fmt.Errorf("decrypt: %w", err)
	}

	return plaintext, md.CachedFile, nil
}

// ListReceived returns metadata for all cached files.
func (fs *FileStore) ListReceived() ([]CachedFile, error) {
	filesDir := filepath.Join(fs.dataDir, "files")
	entries, err := os.ReadDir(filesDir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("readdir files: %w", err)
	}

	var out []CachedFile
	for _, e := range entries {
		if filepath.Ext(e.Name()) != ".meta" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(filesDir, e.Name()))
		if err != nil {
			continue
		}
		type metaOnDisk struct {
			Nonce string `json:"nonce"`
			CachedFile
		}
		var md metaOnDisk
		if err := json.Unmarshal(data, &md); err != nil {
			continue
		}
		out = append(out, md.CachedFile)
	}
	return out, nil
}

// ResignManifests re-signs all manifests in the share index with a new key.
func (fs *FileStore) ResignManifests(newFP string, newPriv ed25519.PrivateKey) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	for id, sf := range fs.shareIndex {
		sf.Manifest.OriginalOwner = newFP
		sig, err := crypto.SignManifest(sf.Manifest, newPriv)
		if err != nil {
			return fmt.Errorf("re-sign %s: %w", id, err)
		}
		sf.ManifestSig = sig
		fs.shareIndex[id] = sf
	}
	return fs.saveIndexLocked()
}

func (fs *FileStore) saveIndexLocked() error {
	data, err := json.MarshalIndent(fs.shareIndex, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal share_index: %w", err)
	}
	indexPath := filepath.Join(fs.dataDir, "share_index.json")
	return os.WriteFile(indexPath, data, 0600)
}
