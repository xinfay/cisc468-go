package cli

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/xinfay/cisc468-go/internal/crypto"
	"github.com/xinfay/cisc468-go/internal/discovery"
	"github.com/xinfay/cisc468-go/internal/network"
	"github.com/xinfay/cisc468-go/internal/protocol"
	"github.com/xinfay/cisc468-go/internal/store"
)

const chunkSize = 512 * 1024 // 512 KB

// App holds all shared state for the CLI.
type App struct {
	DataDir    string
	StorageKey []byte
	LocalFP    string
	LocalPriv  ed25519.PrivateKey
	LocalPub   ed25519.PublicKey
	Contacts   *store.ContactStore
	Files      *store.FileStore
	Server     *network.Server
	Port       int
}

// Init performs the startup sequence: identity, TLS, stores, server.
func Init(dataDir string, port int) (*App, error) {
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}

	reader := bufio.NewReader(os.Stdin)

	identKeyPath := filepath.Join(dataDir, "identity.key")
	identMetaPath := filepath.Join(dataDir, "identity.key.meta")

	var localPub ed25519.PublicKey
	var localPriv ed25519.PrivateKey
	var storageKey []byte

	if _, err := os.Stat(identKeyPath); os.IsNotExist(err) {
		// Generate new identity.
		pub, priv, err := crypto.GenerateIdentityKey()
		if err != nil {
			return nil, fmt.Errorf("generate identity: %w", err)
		}

		fmt.Print("Set passphrase for identity key: ")
		passphrase, _ := reader.ReadString('\n')
		passphrase = strings.TrimSpace(passphrase)

		salt, err := crypto.GenerateSalt()
		if err != nil {
			return nil, fmt.Errorf("generate salt: %w", err)
		}

		storageKey = crypto.DeriveKey([]byte(passphrase), salt)

		encrypted, err := crypto.Encrypt(storageKey, priv.Seed())
		if err != nil {
			return nil, fmt.Errorf("encrypt identity: %w", err)
		}

		if err := os.WriteFile(identKeyPath, encrypted, 0600); err != nil {
			return nil, fmt.Errorf("write identity.key: %w", err)
		}

		meta := map[string]string{
			"salt":   base64.StdEncoding.EncodeToString(salt),
			"pubkey": crypto.PubKeyToBase64(pub),
		}
		metaJSON, _ := json.Marshal(meta)
		if err := os.WriteFile(identMetaPath, metaJSON, 0600); err != nil {
			return nil, fmt.Errorf("write identity.key.meta: %w", err)
		}

		localPub = pub
		localPriv = priv
	} else {
		// Load existing identity.
		metaData, err := os.ReadFile(identMetaPath)
		if err != nil {
			return nil, fmt.Errorf("read identity.key.meta: %w", err)
		}
		var meta map[string]string
		if err := json.Unmarshal(metaData, &meta); err != nil {
			return nil, fmt.Errorf("unmarshal identity meta: %w", err)
		}

		salt, err := base64.StdEncoding.DecodeString(meta["salt"])
		if err != nil {
			return nil, fmt.Errorf("decode salt: %w", err)
		}

		fmt.Print("Enter passphrase: ")
		passphrase, _ := reader.ReadString('\n')
		passphrase = strings.TrimSpace(passphrase)

		storageKey = crypto.DeriveKey([]byte(passphrase), salt)

		encData, err := os.ReadFile(identKeyPath)
		if err != nil {
			return nil, fmt.Errorf("read identity.key: %w", err)
		}

		seed, err := crypto.Decrypt(storageKey, encData)
		if err != nil {
			return nil, fmt.Errorf("decrypt identity (wrong passphrase?): %w", err)
		}

		localPriv = ed25519.NewKeyFromSeed(seed)
		localPub = localPriv.Public().(ed25519.PublicKey)
	}

	localFP := crypto.Fingerprint(localPub)

	// TLS cert.
	if _, err := network.LoadOrCreateTLSCert(dataDir); err != nil {
		return nil, fmt.Errorf("tls cert: %w", err)
	}

	// Stores.
	contacts, err := store.NewContactStore(dataDir, storageKey)
	if err != nil {
		return nil, fmt.Errorf("contact store: %w", err)
	}
	files, err := store.NewFileStore(dataDir, storageKey)
	if err != nil {
		return nil, fmt.Errorf("file store: %w", err)
	}

	app := &App{
		DataDir:    dataDir,
		StorageKey: storageKey,
		LocalFP:    localFP,
		LocalPriv:  localPriv,
		LocalPub:   localPub,
		Contacts:   contacts,
		Files:      files,
		Port:       port,
	}

	app.Server = &network.Server{
		DataDir:   dataDir,
		LocalFP:   localFP,
		LocalPriv: localPriv,
		LocalPub:  localPub,
	}

	return app, nil
}

// CmdServe starts the server and loops on stdin for approve/deny.
func (app *App) CmdServe() error {
	reader := bufio.NewReader(os.Stdin)

	app.Server.OnContactRequest = func(sess *network.Session, fp, pubkeyBase64 string) bool {
		fmt.Printf("[incoming] Contact request from %s\nApprove? [y/N]: ", fp)
		line, _ := reader.ReadString('\n')
		if strings.TrimSpace(strings.ToLower(line)) == "y" {
			pub, err := crypto.PubKeyFromBase64(pubkeyBase64)
			if err == nil {
				app.Contacts.Add(store.Contact{
					Fingerprint: fp,
					PubKey:      pubkeyBase64,
					Name:        fp[:16],
					Verified:    true,
				})
				_ = pub
			}
			return true
		}
		return false
	}

	app.Server.OnListFiles = func(sess *network.Session) []protocol.FileEntry {
		return app.Files.ListAll(app.LocalFP)
	}

	app.Server.OnFileRequest = func(sess *network.Session, fileID string) bool {
		sf, ok := app.Files.GetShared(fileID)
		if !ok {
			fmt.Printf("[incoming] File request for unknown file_id: %s\n", fileID)
			return false
		}
		fmt.Printf("[incoming] %s requests file %q (file_id: %s)\nApprove? [y/N]: ",
			sess.PeerFP, sf.Filename, fileID)
		line, _ := reader.ReadString('\n')
		if strings.TrimSpace(strings.ToLower(line)) == "y" {
			go func() {
				if err := SendFile(sess, sf, app.LocalFP, app.LocalPriv); err != nil {
					fmt.Printf("send file error: %v\n", err)
				}
			}()
			return true
		}
		return false
	}

	addr := fmt.Sprintf(":%d", app.Port)
	cancel, err := app.Server.ListenAndServe(addr)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	defer cancel()

	// Register mDNS.
	txt := []string{fmt.Sprintf("fingerprint=%s", app.LocalFP)}
	shutdown, err := discovery.Register(app.LocalFP[:16], app.Port, txt)
	if err != nil {
		fmt.Printf("warning: mDNS registration failed: %v\n", err)
	} else {
		defer shutdown()
	}

	fmt.Printf("Listening on %s\nFingerprint: %s\n", addr, app.LocalFP)
	fmt.Println("Press Ctrl-C to exit.")

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	fmt.Println("\nShutting down.")
	return nil
}

// CmdDiscover scans for LAN peers.
func (app *App) CmdDiscover() error {
	peers, err := discovery.Browse(app.LocalFP, 5*1e9) // 5 seconds
	if err != nil {
		return err
	}
	if len(peers) == 0 {
		fmt.Println("No peers found.")
		return nil
	}
	for _, p := range peers {
		status := "unknown"
		if app.Contacts.IsTrusted(p.Fingerprint) {
			status = "trusted"
		}
		fmt.Printf("  %s at %s:%d  [%s]\n", p.Fingerprint, p.Addr, p.Port, status)
	}
	return nil
}

// CmdAddContact connects to a peer and adds them as a contact.
func (app *App) CmdAddContact(hostPort string) error {
	sess, err := network.Dial(hostPort, app.LocalFP, app.LocalPriv, app.LocalPub, app.Port)
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer sess.Close()

	fmt.Printf("Peer fingerprint: %s\n", sess.PeerFP)
	fmt.Print("Have you verified this fingerprint out-of-band? [y/N]: ")

	reader := bufio.NewReader(os.Stdin)
	line, _ := reader.ReadString('\n')
	if strings.TrimSpace(strings.ToLower(line)) != "y" {
		fmt.Println("Aborting. Run add-contact again after you verify.")
		return nil
	}

	// Send CONTACT_REQUEST.
	if err := sess.Send(protocol.TypeContactRequest, protocol.ContactPayload{
		Fingerprint: app.LocalFP,
		PubKey:      crypto.PubKeyToBase64(app.LocalPub),
	}, app.LocalFP, app.LocalPriv); err != nil {
		return fmt.Errorf("send CONTACT_REQUEST: %w", err)
	}

	// Wait for CONTACT_ACCEPT.
	env, err := sess.Recv()
	if err != nil {
		return fmt.Errorf("recv: %w", err)
	}
	if env.Type != protocol.TypeContactAccept {
		return fmt.Errorf("expected CONTACT_ACCEPT, got %s", env.Type)
	}

	var p protocol.ContactPayload
	json.Unmarshal(env.Payload, &p)

	app.Contacts.Add(store.Contact{
		Fingerprint: sess.PeerFP,
		PubKey:      p.PubKey,
		Name:        hostPort,
		Verified:    true,
	})
	fmt.Printf("Contact added: %s\n", sess.PeerFP)
	return nil
}

// CmdListContacts prints all contacts.
func (app *App) CmdListContacts() {
	contacts := app.Contacts.All()
	if len(contacts) == 0 {
		fmt.Println("No contacts.")
		return
	}
	for _, c := range contacts {
		fmt.Printf("  %s  %s  verified=%t  reverify=%t\n",
			c.Fingerprint, c.Name, c.Verified, c.RequiresReverification)
	}
}

// CmdVerifyContact marks a contact as verified.
func (app *App) CmdVerifyContact(fingerprint string) error {
	if err := app.Contacts.SetVerified(fingerprint); err != nil {
		return err
	}
	fmt.Printf("Contact %s marked as verified.\n", fingerprint)
	return nil
}

// CmdShare adds a file to the share index.
func (app *App) CmdShare(path string) error {
	sf, err := app.Files.AddShared(path, app.LocalFP, app.LocalPriv)
	if err != nil {
		return err
	}
	fmt.Printf("Shared: %s (file_id: %s)\n", sf.Filename, sf.FileID)
	return nil
}

// CmdUnshare removes a file from the share index.
func (app *App) CmdUnshare(fileID string) error {
	if err := app.Files.RemoveShared(fileID); err != nil {
		return err
	}
	fmt.Printf("Unshared: %s\n", fileID)
	return nil
}

// CmdListFiles connects to a peer and lists their files.
func (app *App) CmdListFiles(hostPort string) error {
	sess, err := network.Dial(hostPort, app.LocalFP, app.LocalPriv, app.LocalPub, app.Port)
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer sess.Close()

	if c, ok := app.Contacts.Get(sess.PeerFP); ok && c.RequiresReverification {
		return fmt.Errorf("ERROR: peer %s requires re-verification after key rotation", sess.PeerFP)
	}

	// Handshake.
	if err := network.PerformHandshakeInitiator(sess, app.LocalFP, app.LocalPriv, app.Contacts); err != nil {
		return fmt.Errorf("handshake: %w", err)
	}

	// Send LIST_FILES_REQUEST.
	if err := sess.Send(protocol.TypeListFilesRequest, struct{}{}, app.LocalFP, app.LocalPriv); err != nil {
		return fmt.Errorf("send: %w", err)
	}

	env, err := sess.Recv()
	if err != nil {
		return fmt.Errorf("recv: %w", err)
	}
	if env.Type != protocol.TypeListFilesResponse {
		return fmt.Errorf("expected LIST_FILES_RESPONSE, got %s", env.Type)
	}

	var resp protocol.ListFilesResponsePayload
	if err := json.Unmarshal(env.Payload, &resp); err != nil {
		return fmt.Errorf("unmarshal: %w", err)
	}

	if len(resp.Files) == 0 {
		fmt.Println("No files available.")
		return nil
	}
	for _, f := range resp.Files {
		origin := "owned"
		if f.Cached {
			origin = fmt.Sprintf("cached from %s", f.OriginalOwner)
		}
		fmt.Printf("  %s  %s  %d bytes  [%s]\n", f.FileID, f.Filename, f.Size, origin)
	}
	return nil
}

// CmdRequestFile downloads a file from a peer.
func (app *App) CmdRequestFile(hostPort, fileID, outPath string) error {
	sess, err := network.Dial(hostPort, app.LocalFP, app.LocalPriv, app.LocalPub, app.Port)
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer sess.Close()

	if c, ok := app.Contacts.Get(sess.PeerFP); ok && c.RequiresReverification {
		return fmt.Errorf("ERROR: peer %s requires re-verification after key rotation", sess.PeerFP)
	}

	if err := network.PerformHandshakeInitiator(sess, app.LocalFP, app.LocalPriv, app.Contacts); err != nil {
		return fmt.Errorf("handshake: %w", err)
	}

	// Send FILE_REQUEST.
	if err := sess.Send(protocol.TypeFileRequest, protocol.FileRequestPayload{
		FileID: fileID,
	}, app.LocalFP, app.LocalPriv); err != nil {
		return fmt.Errorf("send FILE_REQUEST: %w", err)
	}

	// Wait for FILE_APPROVE or FILE_DENY.
	env, err := sess.Recv()
	if err != nil {
		return fmt.Errorf("recv: %w", err)
	}
	switch env.Type {
	case protocol.TypeFileDeny:
		var deny protocol.FileDenyPayload
		json.Unmarshal(env.Payload, &deny)
		return fmt.Errorf("file denied: %s", deny.Reason)
	case protocol.TypeFileApprove:
		// proceed
	default:
		return fmt.Errorf("unexpected response: %s", env.Type)
	}

	// Receive TRANSFER_START.
	env, err = sess.Recv()
	if err != nil {
		return fmt.Errorf("recv TRANSFER_START: %w", err)
	}
	if env.Type != protocol.TypeTransferStart {
		return fmt.Errorf("expected TRANSFER_START, got %s", env.Type)
	}

	var ts protocol.TransferStartPayload
	if err := json.Unmarshal(env.Payload, &ts); err != nil {
		return fmt.Errorf("unmarshal TRANSFER_START: %w", err)
	}

	// Verify manifest signature if present.
	if ts.Manifest != nil && ts.ManifestSig != "" {
		ownerPub, ok := app.Contacts.LookupPubKey(ts.Manifest.OriginalOwner)
		if ok {
			if err := crypto.VerifyManifest(*ts.Manifest, ts.ManifestSig, ownerPub); err != nil {
				return fmt.Errorf("manifest signature invalid: %w", err)
			}
		}
	}

	// Receive chunks.
	var assembled []byte
	for i := 0; i < ts.TotalChunks; i++ {
		env, err = sess.Recv()
		if err != nil {
			return fmt.Errorf("recv chunk %d: %w", i, err)
		}
		if env.Type != protocol.TypeChunk {
			return fmt.Errorf("expected CHUNK, got %s", env.Type)
		}

		var chunk protocol.ChunkPayload
		if err := json.Unmarshal(env.Payload, &chunk); err != nil {
			return fmt.Errorf("unmarshal chunk: %w", err)
		}

		ciphertext, err := base64.StdEncoding.DecodeString(chunk.Data)
		if err != nil {
			return fmt.Errorf("decode chunk data: %w", err)
		}

		nonce := crypto.ChunkNonce(sess.Keys.NonceRX, chunk.Index)
		aad, err := base64.StdEncoding.DecodeString(chunk.AAD)
		if err != nil {
			return fmt.Errorf("decode chunk aad: %w", err)
		}

		block, err := aes.NewCipher(sess.Keys.KeyRX)
		if err != nil {
			return fmt.Errorf("aes cipher: %w", err)
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return fmt.Errorf("gcm: %w", err)
		}
		plainChunk, err := gcm.Open(nil, nonce, ciphertext, aad)
		if err != nil {
			return fmt.Errorf("decrypt chunk %d: %w", i, err)
		}

		assembled = append(assembled, plainChunk...)
	}

	// Receive TRANSFER_DONE.
	env, err = sess.Recv()
	if err != nil {
		return fmt.Errorf("recv TRANSFER_DONE: %w", err)
	}

	// Verify hash.
	if ts.Manifest != nil {
		gotHash := crypto.HashBytes(assembled)
		if gotHash != ts.Manifest.SHA256Hex {
			return fmt.Errorf("ERROR: file hash mismatch — expected %s, got %s. File discarded", ts.Manifest.SHA256Hex, gotHash)
		}
	}

	// Determine output path.
	if outPath == "" {
		outPath = ts.Filename
	}

	if err := os.WriteFile(outPath, assembled, 0644); err != nil {
		return fmt.Errorf("write file: %w", err)
	}

	// Cache received file.
	if ts.Manifest != nil {
		app.Files.SaveReceived(assembled, *ts.Manifest, ts.ManifestSig, true)
	}

	fmt.Printf("Transfer complete: %s (%d bytes)\n", ts.Filename, len(assembled))
	return nil
}

// CmdRotateKey generates a new identity key and notifies contacts.
func (app *App) CmdRotateKey() error {
	reader := bufio.NewReader(os.Stdin)
	fmt.Print("Confirm passphrase for new key: ")
	passphrase, _ := reader.ReadString('\n')
	passphrase = strings.TrimSpace(passphrase)

	newPub, newPriv, err := crypto.GenerateIdentityKey()
	if err != nil {
		return fmt.Errorf("generate new key: %w", err)
	}
	newFP := crypto.Fingerprint(newPub)

	// Re-derive storage key with new salt.
	newSalt, err := crypto.GenerateSalt()
	if err != nil {
		return fmt.Errorf("generate salt: %w", err)
	}
	newStorageKey := crypto.DeriveKey([]byte(passphrase), newSalt)

	// Encrypt new identity key.
	encrypted, err := crypto.Encrypt(newStorageKey, newPriv.Seed())
	if err != nil {
		return fmt.Errorf("encrypt new key: %w", err)
	}

	identKeyPath := filepath.Join(app.DataDir, "identity.key")
	identMetaPath := filepath.Join(app.DataDir, "identity.key.meta")

	if err := os.WriteFile(identKeyPath, encrypted, 0600); err != nil {
		return fmt.Errorf("write identity.key: %w", err)
	}

	meta := map[string]string{
		"salt":   base64.StdEncoding.EncodeToString(newSalt),
		"pubkey": crypto.PubKeyToBase64(newPub),
	}
	metaJSON, _ := json.Marshal(meta)
	if err := os.WriteFile(identMetaPath, metaJSON, 0600); err != nil {
		return fmt.Errorf("write identity.key.meta: %w", err)
	}

	oldFP := app.LocalFP

	// Re-sign manifests.
	if err := app.Files.ResignManifests(newFP, newPriv); err != nil {
		return fmt.Errorf("re-sign manifests: %w", err)
	}

	// Notify reachable contacts; mark unreachable for reverification.
	for _, c := range app.Contacts.All() {
		sess, err := network.Dial(c.Name, app.LocalFP, app.LocalPriv, app.LocalPub, app.Port)
		if err != nil {
			app.Contacts.SetRequiresReverification(c.Fingerprint)
			continue
		}
		sess.Send(protocol.TypeKeyRotateNotice, protocol.KeyRotatePayload{
			OldFingerprint: oldFP,
			NewFingerprint: newFP,
			NewPubKey:      crypto.PubKeyToBase64(newPub),
		}, app.LocalFP, app.LocalPriv)
		sess.Close()
	}

	app.LocalFP = newFP
	app.LocalPriv = newPriv
	app.LocalPub = newPub
	app.StorageKey = newStorageKey

	fmt.Printf("Key rotated.\n  Old: %s\n  New: %s\n", oldFP, newFP)
	return nil
}

// SendFile streams a file to an open, handshaked session.
func SendFile(sess *network.Session, sf store.SharedFile, localFP string, localPriv ed25519.PrivateKey) error {
	data, err := os.ReadFile(sf.Path)
	if err != nil {
		return fmt.Errorf("read file: %w", err)
	}

	totalChunks := (len(data) + chunkSize - 1) / chunkSize
	if totalChunks == 0 {
		totalChunks = 1
	}

	// Send TRANSFER_START.
	if err := sess.Send(protocol.TypeTransferStart, protocol.TransferStartPayload{
		FileID:      sf.FileID,
		Filename:    sf.Filename,
		Size:        sf.Size,
		TotalChunks: totalChunks,
		Manifest:    &sf.Manifest,
		ManifestSig: sf.ManifestSig,
	}, localFP, localPriv); err != nil {
		return fmt.Errorf("send TRANSFER_START: %w", err)
	}

	// Send chunks.
	for i := 0; i < totalChunks; i++ {
		start := i * chunkSize
		end := start + chunkSize
		if end > len(data) {
			end = len(data)
		}
		chunk := data[start:end]

		nonce := crypto.ChunkNonce(sess.Keys.NonceTX, uint64(i))
		// We need a unique message ID for AAD — generate it here so Send can use it.
		// Actually, Send generates the ID internally. For AAD we need the envelope ID.
		// We'll build the envelope manually for chunks.
		msgID := fmt.Sprintf("chunk-%s-%d", sf.FileID, i)
		aad := crypto.BuildChunkAAD(sf.FileID, uint64(i), uint64(totalChunks), msgID)

		block, err := aes.NewCipher(sess.Keys.KeyTX)
		if err != nil {
			return fmt.Errorf("aes cipher: %w", err)
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return fmt.Errorf("gcm: %w", err)
		}
		ciphertext := gcm.Seal(nil, nonce, chunk, aad)

		if err := sess.Send(protocol.TypeChunk, protocol.ChunkPayload{
			FileID: sf.FileID,
			Index:  uint64(i),
			Total:  uint64(totalChunks),
			Data:   base64.StdEncoding.EncodeToString(ciphertext),
			Nonce:  base64.StdEncoding.EncodeToString(nonce),
			AAD:    base64.StdEncoding.EncodeToString(aad),
		}, localFP, localPriv); err != nil {
			return fmt.Errorf("send chunk %d: %w", i, err)
		}
	}

	// Send TRANSFER_DONE.
	return sess.Send(protocol.TypeTransferDone, protocol.TransferDonePayload{
		FileID: sf.FileID,
	}, localFP, localPriv)
}
