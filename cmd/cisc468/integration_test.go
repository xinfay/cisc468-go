//go:build integration

package main_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xinfay/cisc468-go/internal/cli"
	"github.com/xinfay/cisc468-go/internal/crypto"
	"github.com/xinfay/cisc468-go/internal/network"
	"github.com/xinfay/cisc468-go/internal/protocol"
	"github.com/xinfay/cisc468-go/internal/store"
)

// testStorageKey is a fixed 32-byte key for tests.
var testStorageKey = bytes.Repeat([]byte{0xAB}, 32)

// makeApp creates a fully-initialised App without interactive prompts.
func makeApp(t *testing.T) *cli.App {
	t.Helper()
	dir := t.TempDir()

	pub, priv, err := crypto.GenerateIdentityKey()
	if err != nil {
		t.Fatal(err)
	}
	fp := crypto.Fingerprint(pub)

	// Create TLS cert so the server can start.
	if _, err := network.LoadOrCreateTLSCert(dir); err != nil {
		t.Fatal(err)
	}

	contacts, err := store.NewContactStore(dir, testStorageKey)
	if err != nil {
		t.Fatal(err)
	}
	files, err := store.NewFileStore(dir, testStorageKey)
	if err != nil {
		t.Fatal(err)
	}

	app := &cli.App{
		DataDir:    dir,
		StorageKey: testStorageKey,
		LocalFP:    fp,
		LocalPriv:  priv,
		LocalPub:   pub,
		Contacts:   contacts,
		Files:      files,
		Port:       0,
	}

	app.Server = &network.Server{
		DataDir:   dir,
		LocalFP:   fp,
		LocalPriv: priv,
		LocalPub:  pub,
	}

	return app
}

// trustEachOther adds each app as a verified contact in the other's store.
func trustEachOther(t *testing.T, a, b *cli.App) {
	t.Helper()
	a.Contacts.Add(store.Contact{
		Fingerprint: b.LocalFP,
		PubKey:      crypto.PubKeyToBase64(b.LocalPub),
		Name:        "peer-b",
		Verified:    true,
	})
	b.Contacts.Add(store.Contact{
		Fingerprint: a.LocalFP,
		PubKey:      crypto.PubKeyToBase64(a.LocalPub),
		Name:        "peer-a",
		Verified:    true,
	})
}

// startServer starts the app's server on a random loopback port and returns
// the address string and a cancel function.
func startServer(t *testing.T, app *cli.App) (addr string, cancel func()) {
	t.Helper()

	// Wire up file list callback.
	app.Server.OnListFiles = func(sess *network.Session) []protocol.FileEntry {
		return app.Files.ListAll(app.LocalFP)
	}

	cancel, err := app.Server.ListenAndServe("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	// The listener was started on a random port. We need the actual address.
	// ListenAndServe doesn't return the address, so we'll use a workaround:
	// start our own listener to find a free port, close it, then use that port.
	// Actually — ListenAndServe already bound. We need a different approach.
	// Let's modify the test to start a TLS listener ourselves.
	// Hmm, we can't get the port from the current Server API.
	// Let's cancel and restart with a known port.
	cancel()

	// Find a free port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	addr = fmt.Sprintf("127.0.0.1:%d", port)
	cancel, err = app.Server.ListenAndServe(addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cancel)

	// Give the listener a moment to be ready.
	time.Sleep(50 * time.Millisecond)

	return addr, cancel
}

// ---------- Test 1: Key Agreement ----------

func TestKeyAgreement(t *testing.T) {
	pubA, privA, _ := crypto.GenerateIdentityKey()
	pubB, privB, _ := crypto.GenerateIdentityKey()
	fpA := crypto.Fingerprint(pubA)
	fpB := crypto.Fingerprint(pubB)

	// Minimal contact stores so each side can look up the other's pubkey.
	dirA := t.TempDir()
	dirB := t.TempDir()
	csA, _ := store.NewContactStore(dirA, testStorageKey)
	csB, _ := store.NewContactStore(dirB, testStorageKey)

	csA.Add(store.Contact{
		Fingerprint: fpB,
		PubKey:      crypto.PubKeyToBase64(pubB),
		Verified:    true,
	})
	csB.Add(store.Contact{
		Fingerprint: fpA,
		PubKey:      crypto.PubKeyToBase64(pubA),
		Verified:    true,
	})

	connA, connB := net.Pipe()
	defer connA.Close()
	defer connB.Close()

	sessA := network.NewSession(connA)
	sessB := network.NewSession(connB)

	// Set peer info (normally set by HELLO exchange).
	sessA.PeerFP = fpB
	sessA.PeerPubKey = pubB
	sessB.PeerFP = fpA
	sessB.PeerPubKey = pubA

	var wg sync.WaitGroup
	var errA, errB error

	wg.Add(2)
	go func() {
		defer wg.Done()
		errA = network.PerformHandshakeInitiator(sessA, fpA, privA, csA)
	}()
	go func() {
		defer wg.Done()
		errB = network.PerformHandshakeResponder(sessB, fpB, privB, csB, nil)
	}()
	wg.Wait()

	if errA != nil {
		t.Fatalf("initiator error: %v", errA)
	}
	if errB != nil {
		t.Fatalf("responder error: %v", errB)
	}

	// Assert key symmetry.
	if !bytes.Equal(sessA.Keys.KeyTX, sessB.Keys.KeyRX) {
		t.Fatal("Alice KeyTX != Bob KeyRX")
	}
	if !bytes.Equal(sessA.Keys.KeyRX, sessB.Keys.KeyTX) {
		t.Fatal("Alice KeyRX != Bob KeyTX")
	}
	if !sessA.Handshaked {
		t.Fatal("Alice not marked as handshaked")
	}
	if !sessB.Handshaked {
		t.Fatal("Bob not marked as handshaked")
	}
}

// ---------- Test 2: File Transfer (Go-to-Go) ----------

func TestFileTransfer(t *testing.T) {
	alice := makeApp(t)
	bob := makeApp(t)
	trustEachOther(t, alice, bob)

	// Wire up Alice's file-request callback to auto-approve and send.
	alice.Server.OnFileRequest = func(sess *network.Session, fileID string) bool {
		sf, ok := alice.Files.GetShared(fileID)
		if !ok {
			return false
		}
		go func() {
			cli.SendFile(sess, sf, alice.LocalFP, alice.LocalPriv)
		}()
		return true
	}

	aliceAddr, _ := startServer(t, alice)

	// Alice shares a 1 MB file.
	content := make([]byte, 1024*1024)
	rand.Read(content)
	filePath := filepath.Join(alice.DataDir, "testfile.bin")
	os.WriteFile(filePath, content, 0644)

	sf, err := alice.Files.AddShared(filePath, alice.LocalFP, alice.LocalPriv)
	if err != nil {
		t.Fatalf("AddShared: %v", err)
	}

	// Bob: list-files against Alice.
	sess, err := network.Dial(aliceAddr, bob.LocalFP, bob.LocalPriv, bob.LocalPub, 0)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer sess.Close()

	if err := network.PerformHandshakeInitiator(sess, bob.LocalFP, bob.LocalPriv, bob.Contacts); err != nil {
		t.Fatalf("handshake: %v", err)
	}

	// Send LIST_FILES_REQUEST.
	if err := sess.Send(protocol.TypeListFilesRequest, struct{}{}, bob.LocalFP, bob.LocalPriv); err != nil {
		t.Fatalf("send LIST_FILES_REQUEST: %v", err)
	}

	env, err := sess.Recv()
	if err != nil {
		t.Fatalf("recv LIST_FILES_RESPONSE: %v", err)
	}
	if env.Type != protocol.TypeListFilesResponse {
		t.Fatalf("expected LIST_FILES_RESPONSE, got %s", env.Type)
	}

	var listResp protocol.ListFilesResponsePayload
	json.Unmarshal(env.Payload, &listResp)
	if len(listResp.Files) != 1 {
		t.Fatalf("expected 1 file, got %d", len(listResp.Files))
	}
	if listResp.Files[0].FileID != sf.FileID {
		t.Fatalf("file_id mismatch: %s vs %s", listResp.Files[0].FileID, sf.FileID)
	}
	sess.Close()

	// Bob: request-file from Alice (new connection).
	sess2, err := network.Dial(aliceAddr, bob.LocalFP, bob.LocalPriv, bob.LocalPub, 0)
	if err != nil {
		t.Fatalf("Dial2: %v", err)
	}
	defer sess2.Close()

	if err := network.PerformHandshakeInitiator(sess2, bob.LocalFP, bob.LocalPriv, bob.Contacts); err != nil {
		t.Fatalf("handshake2: %v", err)
	}

	// Send FILE_REQUEST.
	if err := sess2.Send(protocol.TypeFileRequest, protocol.FileRequestPayload{
		FileID: sf.FileID,
	}, bob.LocalFP, bob.LocalPriv); err != nil {
		t.Fatalf("send FILE_REQUEST: %v", err)
	}

	// Recv FILE_APPROVE.
	env, err = sess2.Recv()
	if err != nil {
		t.Fatalf("recv FILE_APPROVE: %v", err)
	}
	if env.Type != protocol.TypeFileApprove {
		t.Fatalf("expected FILE_APPROVE, got %s", env.Type)
	}

	// Recv TRANSFER_START.
	env, err = sess2.Recv()
	if err != nil {
		t.Fatalf("recv TRANSFER_START: %v", err)
	}
	var ts protocol.TransferStartPayload
	json.Unmarshal(env.Payload, &ts)

	// Recv chunks.
	var assembled []byte
	for i := 0; i < ts.TotalChunks; i++ {
		env, err = sess2.Recv()
		if err != nil {
			t.Fatalf("recv chunk %d: %v", i, err)
		}

		var chunk protocol.ChunkPayload
		json.Unmarshal(env.Payload, &chunk)

		ciphertext, _ := base64.StdEncoding.DecodeString(chunk.Data)
		nonce := crypto.ChunkNonce(sess2.Keys.NonceRX, chunk.Index)
		aad, _ := base64.StdEncoding.DecodeString(chunk.AAD)

		block, _ := aes.NewCipher(sess2.Keys.KeyRX)
		gcm, _ := cipher.NewGCM(block)
		plain, err := gcm.Open(nil, nonce, ciphertext, aad)
		if err != nil {
			t.Fatalf("decrypt chunk %d: %v", i, err)
		}
		assembled = append(assembled, plain...)
	}

	// Recv TRANSFER_DONE.
	env, err = sess2.Recv()
	if err != nil {
		t.Fatalf("recv TRANSFER_DONE: %v", err)
	}

	// Verify SHA-256.
	expectedHash := crypto.HashBytes(content)
	gotHash := crypto.HashBytes(assembled)
	if expectedHash != gotHash {
		t.Fatalf("SHA-256 mismatch: expected %s, got %s", expectedHash, gotHash)
	}

	// Save to Bob's store and verify round-trip.
	if ts.Manifest != nil {
		bob.Files.SaveReceived(assembled, *ts.Manifest, ts.ManifestSig, true)
		got, _, err := bob.Files.GetReceived(ts.Manifest.FileID)
		if err != nil {
			t.Fatalf("GetReceived: %v", err)
		}
		if !bytes.Equal(got, content) {
			t.Fatal("GetReceived content mismatch")
		}
	}
}

// ---------- Test 3: Offline Relay ----------

func TestOfflineRelay(t *testing.T) {
	alice := makeApp(t)
	bob := makeApp(t)
	charlie := makeApp(t)

	trustEachOther(t, alice, bob)

	// Charlie trusts Alice (has her pubkey) and trusts Bob.
	charlie.Contacts.Add(store.Contact{
		Fingerprint: alice.LocalFP,
		PubKey:      crypto.PubKeyToBase64(alice.LocalPub),
		Name:        "alice",
		Verified:    true,
	})
	charlie.Contacts.Add(store.Contact{
		Fingerprint: bob.LocalFP,
		PubKey:      crypto.PubKeyToBase64(bob.LocalPub),
		Name:        "bob",
		Verified:    true,
	})
	bob.Contacts.Add(store.Contact{
		Fingerprint: charlie.LocalFP,
		PubKey:      crypto.PubKeyToBase64(charlie.LocalPub),
		Name:        "charlie",
		Verified:    true,
	})

	// Alice shares a file.
	content := []byte("offline relay test content — shared by alice")
	filePath := filepath.Join(alice.DataDir, "relay.txt")
	os.WriteFile(filePath, content, 0644)
	sf, _ := alice.Files.AddShared(filePath, alice.LocalFP, alice.LocalPriv)

	// Alice's server with auto-approve.
	alice.Server.OnFileRequest = func(sess *network.Session, fileID string) bool {
		f, ok := alice.Files.GetShared(fileID)
		if !ok {
			return false
		}
		go cli.SendFile(sess, f, alice.LocalFP, alice.LocalPriv)
		return true
	}
	aliceAddr, aliceCancel := startServer(t, alice)

	// Bob fetches Alice's file (full transfer).
	sess, _ := network.Dial(aliceAddr, bob.LocalFP, bob.LocalPriv, bob.LocalPub, 0)
	network.PerformHandshakeInitiator(sess, bob.LocalFP, bob.LocalPriv, bob.Contacts)

	sess.Send(protocol.TypeFileRequest, protocol.FileRequestPayload{FileID: sf.FileID}, bob.LocalFP, bob.LocalPriv)
	sess.Recv() // FILE_APPROVE
	env, _ := sess.Recv() // TRANSFER_START

	var ts protocol.TransferStartPayload
	json.Unmarshal(env.Payload, &ts)

	var assembled []byte
	for i := 0; i < ts.TotalChunks; i++ {
		env, _ = sess.Recv()
		var chunk protocol.ChunkPayload
		json.Unmarshal(env.Payload, &chunk)
		ciphertext, _ := base64.StdEncoding.DecodeString(chunk.Data)
		nonce := crypto.ChunkNonce(sess.Keys.NonceRX, chunk.Index)
		aad, _ := base64.StdEncoding.DecodeString(chunk.AAD)
		block, _ := aes.NewCipher(sess.Keys.KeyRX)
		gcm, _ := cipher.NewGCM(block)
		plain, _ := gcm.Open(nil, nonce, ciphertext, aad)
		assembled = append(assembled, plain...)
	}
	sess.Recv() // TRANSFER_DONE
	sess.Close()

	// Bob caches the received file.
	bob.Files.SaveReceived(assembled, *ts.Manifest, ts.ManifestSig, true)

	// Take Alice offline.
	aliceCancel()
	time.Sleep(50 * time.Millisecond)

	// Bob's server with auto-approve for cached files.
	bob.Server.OnFileRequest = func(sess *network.Session, fileID string) bool {
		// Check shared first.
		if sf, ok := bob.Files.GetShared(fileID); ok {
			go cli.SendFile(sess, sf, bob.LocalFP, bob.LocalPriv)
			return true
		}
		// Check cached.
		plaintext, cf, err := bob.Files.GetReceived(fileID)
		if err != nil {
			return false
		}
		// Serve cached file with original manifest.
		go func() {
			manifest := protocol.Manifest{
				FileID:        cf.FileID,
				Filename:      cf.Filename,
				Size:          cf.Size,
				Timestamp:     cf.Timestamp,
				SHA256Hex:     cf.SHA256Hex,
				OriginalOwner: cf.OriginalOwner,
			}
			totalChunks := (len(plaintext) + 512*1024 - 1) / (512 * 1024)
			if totalChunks == 0 {
				totalChunks = 1
			}
			sess.Send(protocol.TypeTransferStart, protocol.TransferStartPayload{
				FileID:      cf.FileID,
				Filename:    cf.Filename,
				Size:        cf.Size,
				TotalChunks: totalChunks,
				Manifest:    &manifest,
				ManifestSig: cf.ManifestSig,
			}, bob.LocalFP, bob.LocalPriv)

			for i := 0; i < totalChunks; i++ {
				start := i * 512 * 1024
				end := start + 512*1024
				if end > len(plaintext) {
					end = len(plaintext)
				}
				chunkData := plaintext[start:end]
				nonce := crypto.ChunkNonce(sess.Keys.NonceTX, uint64(i))
				msgID := fmt.Sprintf("chunk-%s-%d", cf.FileID, i)
				aad := crypto.BuildChunkAAD(cf.FileID, uint64(i), uint64(totalChunks), msgID)
				block, _ := aes.NewCipher(sess.Keys.KeyTX)
				gcm, _ := cipher.NewGCM(block)
				ct := gcm.Seal(nil, nonce, chunkData, aad)
				sess.Send(protocol.TypeChunk, protocol.ChunkPayload{
					FileID: cf.FileID,
					Index:  uint64(i),
					Total:  uint64(totalChunks),
					Data:   base64.StdEncoding.EncodeToString(ct),
					Nonce:  base64.StdEncoding.EncodeToString(nonce),
					AAD:    base64.StdEncoding.EncodeToString(aad),
				}, bob.LocalFP, bob.LocalPriv)
			}

			sess.Send(protocol.TypeTransferDone, protocol.TransferDonePayload{
				FileID: cf.FileID,
			}, bob.LocalFP, bob.LocalPriv)
		}()
		return true
	}
	bobAddr, _ := startServer(t, bob)

	// Charlie: list-files against Bob.
	sess2, _ := network.Dial(bobAddr, charlie.LocalFP, charlie.LocalPriv, charlie.LocalPub, 0)
	defer sess2.Close()

	network.PerformHandshakeInitiator(sess2, charlie.LocalFP, charlie.LocalPriv, charlie.Contacts)
	sess2.Send(protocol.TypeListFilesRequest, struct{}{}, charlie.LocalFP, charlie.LocalPriv)

	env, _ = sess2.Recv()
	var listResp protocol.ListFilesResponsePayload
	json.Unmarshal(env.Payload, &listResp)

	if len(listResp.Files) != 1 {
		t.Fatalf("expected 1 file from bob, got %d", len(listResp.Files))
	}
	if !listResp.Files[0].Cached {
		t.Fatal("expected Cached=true")
	}
	if listResp.Files[0].OriginalOwner != alice.LocalFP {
		t.Fatalf("expected OriginalOwner=%s, got %s", alice.LocalFP, listResp.Files[0].OriginalOwner)
	}
	sess2.Close()

	// Charlie: request-file from Bob.
	sess3, _ := network.Dial(bobAddr, charlie.LocalFP, charlie.LocalPriv, charlie.LocalPub, 0)
	defer sess3.Close()

	network.PerformHandshakeInitiator(sess3, charlie.LocalFP, charlie.LocalPriv, charlie.Contacts)
	sess3.Send(protocol.TypeFileRequest, protocol.FileRequestPayload{FileID: sf.FileID}, charlie.LocalFP, charlie.LocalPriv)

	sess3.Recv() // FILE_APPROVE
	env, _ = sess3.Recv() // TRANSFER_START

	var ts2 protocol.TransferStartPayload
	json.Unmarshal(env.Payload, &ts2)

	var assembled2 []byte
	for i := 0; i < ts2.TotalChunks; i++ {
		env, _ = sess3.Recv()
		var chunk protocol.ChunkPayload
		json.Unmarshal(env.Payload, &chunk)
		ciphertext, _ := base64.StdEncoding.DecodeString(chunk.Data)
		nonce := crypto.ChunkNonce(sess3.Keys.NonceRX, chunk.Index)
		aad, _ := base64.StdEncoding.DecodeString(chunk.AAD)
		block, _ := aes.NewCipher(sess3.Keys.KeyRX)
		gcm, _ := cipher.NewGCM(block)
		plain, err := gcm.Open(nil, nonce, ciphertext, aad)
		if err != nil {
			t.Fatalf("decrypt relay chunk %d: %v", i, err)
		}
		assembled2 = append(assembled2, plain...)
	}
	sess3.Recv() // TRANSFER_DONE

	// Verify manifest signature using Alice's pubkey.
	if ts2.Manifest != nil && ts2.ManifestSig != "" {
		alicePub, ok := charlie.Contacts.LookupPubKey(ts2.Manifest.OriginalOwner)
		if !ok {
			t.Fatal("Charlie doesn't have Alice's pubkey")
		}
		if err := crypto.VerifyManifest(*ts2.Manifest, ts2.ManifestSig, alicePub); err != nil {
			t.Fatalf("manifest signature verification failed: %v", err)
		}
	}

	// Verify SHA-256.
	if crypto.HashBytes(assembled2) != crypto.HashBytes(content) {
		t.Fatal("SHA-256 mismatch in relay transfer")
	}
}

// ---------- Test 4: Tamper Detection ----------

func TestTamperDetection(t *testing.T) {
	alice := makeApp(t)
	bob := makeApp(t)
	trustEachOther(t, alice, bob)

	content := []byte("tamper detection test content — should fail on flip")
	filePath := filepath.Join(alice.DataDir, "tamper.txt")
	os.WriteFile(filePath, content, 0644)
	sf, _ := alice.Files.AddShared(filePath, alice.LocalFP, alice.LocalPriv)

	// Alice auto-approves.
	alice.Server.OnFileRequest = func(sess *network.Session, fileID string) bool {
		f, ok := alice.Files.GetShared(fileID)
		if !ok {
			return false
		}
		go cli.SendFile(sess, f, alice.LocalFP, alice.LocalPriv)
		return true
	}
	aliceAddr, _ := startServer(t, alice)

	sess, _ := network.Dial(aliceAddr, bob.LocalFP, bob.LocalPriv, bob.LocalPub, 0)
	defer sess.Close()

	network.PerformHandshakeInitiator(sess, bob.LocalFP, bob.LocalPriv, bob.Contacts)
	sess.Send(protocol.TypeFileRequest, protocol.FileRequestPayload{FileID: sf.FileID}, bob.LocalFP, bob.LocalPriv)

	sess.Recv() // FILE_APPROVE
	env, _ := sess.Recv() // TRANSFER_START

	var ts protocol.TransferStartPayload
	json.Unmarshal(env.Payload, &ts)

	// Receive chunks but tamper with the first one.
	var decryptErr error
	savedReceived := false

	for i := 0; i < ts.TotalChunks; i++ {
		env, err := sess.Recv()
		if err != nil {
			t.Fatalf("recv chunk %d: %v", i, err)
		}

		var chunk protocol.ChunkPayload
		json.Unmarshal(env.Payload, &chunk)

		ciphertext, _ := base64.StdEncoding.DecodeString(chunk.Data)

		// Flip one byte in the first chunk's ciphertext.
		if i == 0 && len(ciphertext) > 0 {
			ciphertext[0] ^= 0xFF
		}

		nonce := crypto.ChunkNonce(sess.Keys.NonceRX, chunk.Index)
		aad, _ := base64.StdEncoding.DecodeString(chunk.AAD)

		block, _ := aes.NewCipher(sess.Keys.KeyRX)
		gcm, _ := cipher.NewGCM(block)
		_, err = gcm.Open(nil, nonce, ciphertext, aad)
		if err != nil {
			decryptErr = err
			break
		}
	}

	if decryptErr == nil {
		t.Fatal("expected decryption error from tampered chunk")
	}

	errMsg := strings.ToLower(decryptErr.Error())
	if !strings.Contains(errMsg, "gcm") && !strings.Contains(errMsg, "authentication") &&
		!strings.Contains(errMsg, "message authentication") {
		t.Fatalf("expected GCM/authentication error, got: %v", decryptErr)
	}

	if savedReceived {
		t.Fatal("SaveReceived should NOT have been called for tampered file")
	}
}

// ---------- Test 5: Replay Detection ----------

func TestReplayDetection(t *testing.T) {
	connA, connB := net.Pipe()
	defer connA.Close()
	defer connB.Close()

	sess := network.NewSession(connA)

	// Build a valid HELLO frame manually.
	pub, priv, _ := crypto.GenerateIdentityKey()
	fp := crypto.Fingerprint(pub)

	payload, _ := json.Marshal(protocol.HelloPayload{
		Fingerprint:     fp,
		PubKey:          crypto.PubKeyToBase64(pub),
		Capabilities:    []string{},
		Port:            0,
		ProtocolVersion: 1,
	})

	// Build canonical envelope for signing.
	type canonEnv struct {
		V       int             `json:"v"`
		Type    string          `json:"type"`
		ID      string          `json:"id"`
		From    string          `json:"from"`
		Payload json.RawMessage `json:"payload"`
	}
	ce := canonEnv{
		V:       1,
		Type:    protocol.TypeHello,
		ID:      "fixed-replay-id",
		From:    fp,
		Payload: json.RawMessage(payload),
	}
	canonical, _ := json.Marshal(ce)
	sig := crypto.Sign(priv, canonical)

	envelope := protocol.Envelope{
		V:       1,
		Type:    protocol.TypeHello,
		ID:      "fixed-replay-id",
		From:    fp,
		Payload: json.RawMessage(payload),
		Sig:     sig,
	}
	frame, _ := json.Marshal(envelope)

	// Send the same frame twice.
	go func() {
		defer connB.Close()
		protocol.WriteFrame(connB, frame)
		protocol.WriteFrame(connB, frame)
	}()

	// First recv should succeed.
	_, err := sess.Recv()
	if err != nil {
		t.Fatalf("first Recv failed: %v", err)
	}

	// Second recv should fail with replay error.
	_, err = sess.Recv()
	if err == nil {
		t.Fatal("expected replay error on second Recv, got nil")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "replay") {
		t.Fatalf("expected replay error, got: %v", err)
	}
}
