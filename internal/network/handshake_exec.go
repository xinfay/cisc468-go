package network

// Application-layer mutual-authentication handshake (Steps 9).
//
// Sequence:
//   1. Initiator generates ephemeral X25519 key + 32-byte nonce.
//   2. Initiator sends HANDSHAKE_INIT  {ephemeral_pubkey, nonce, protocol_version}.
//   3. Responder generates ephemeral X25519 key + 32-byte nonce.
//   4. Responder builds transcript, signs it, sends HANDSHAKE_RESP
//      {ephemeral_pubkey, nonce, transcript_sig}.
//   5. Initiator verifies HANDSHAKE_RESP envelope sig + transcript_sig.
//   6. Initiator sends second HANDSHAKE_INIT with role="confirm" and its
//      own transcript_sig in the nonce field (repurposed for the confirm step;
//      ephemeral_pubkey is set to its own base64 pub again).
//      A dedicated confirming payload struct (handshakeConfirmPayload) is used;
//      it is marshalled as the Payload so the Envelope type stays HANDSHAKE_INIT.
//   7. Responder verifies initiator's transcript_sig.
//   8. Both sides call crypto.DeriveSessionKeys and set s.Keys / s.Handshaked.
//
// ContactReader is used to look up whether we have the peer's public key in
// our contacts list. If nil, the key from the HELLO exchange is used.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"

	gocrypto "golang.org/x/crypto/curve25519"

	"github.com/xinfay/cisc468-go/internal/crypto"
	"github.com/xinfay/cisc468-go/internal/protocol"
)

// ContactReader allows the handshake to resolve peer public keys from a contacts store.
type ContactReader interface {
	LookupPubKey(fp string) (ed25519.PublicKey, bool)
}

// handshakeConfirmPayload is sent as the confirm HANDSHAKE_INIT.
// role == "confirm"; TranscriptSig carries the initiator's transcript signature.
type handshakeConfirmPayload struct {
	EphemeralPubKey string `json:"ephemeral_pubkey"`
	Nonce           string `json:"nonce"`
	ProtocolVersion int    `json:"protocol_version"`
	Role            string `json:"role"`
	TranscriptSig   string `json:"transcript_sig"`
}

// PerformHandshakeInitiator runs the initiator side.
func PerformHandshakeInitiator(
	s *Session,
	localFP string,
	localPriv ed25519.PrivateKey,
	contacts ContactReader,
) error {
	// Step 1 — ephemeral X25519 key + nonce.
	ephPriv, ephPub, err := generateX25519()
	if err != nil {
		return fmt.Errorf("generate ephemeral key: %w", err)
	}
	nonceInit := make([]byte, 32)
	if _, err := rand.Read(nonceInit); err != nil {
		return fmt.Errorf("generate nonce: %w", err)
	}

	// Step 2 — send HANDSHAKE_INIT.
	initPayload := protocol.HandshakeInitPayload{
		EphemeralPubKey: base64.StdEncoding.EncodeToString(ephPub),
		Nonce:           base64.StdEncoding.EncodeToString(nonceInit),
		ProtocolVersion: 1,
	}
	if err := s.Send(protocol.TypeHandshakeInit, initPayload, localFP, localPriv); err != nil {
		return fmt.Errorf("send HANDSHAKE_INIT: %w", err)
	}

	// Step 3+4 — receive HANDSHAKE_RESP.
	env, err := s.Recv()
	if err != nil {
		return fmt.Errorf("recv HANDSHAKE_RESP: %w", err)
	}
	if env.Type != protocol.TypeHandshakeResp {
		return fmt.Errorf("expected HANDSHAKE_RESP, got %s", env.Type)
	}

	var resp protocol.HandshakeRespPayload
	if err := json.Unmarshal(env.Payload, &resp); err != nil {
		return fmt.Errorf("unmarshal HANDSHAKE_RESP: %w", err)
	}

	peerEphPub, err := base64.StdEncoding.DecodeString(resp.EphemeralPubKey)
	if err != nil {
		return fmt.Errorf("decode peer ephemeral pubkey: %w", err)
	}
	nonceResp, err := base64.StdEncoding.DecodeString(resp.Nonce)
	if err != nil {
		return fmt.Errorf("decode peer nonce: %w", err)
	}

	// Step 5 — verify envelope sig + transcript_sig.
	peerPub := resolvePeerPub(s, contacts)
	if peerPub == nil {
		return fmt.Errorf("peer public key unknown; cannot verify handshake")
	}

	transcript := crypto.BuildTranscript(
		localFP, s.PeerFP,
		ephPub, peerEphPub,
		nonceInit, nonceResp,
	)
	if !crypto.Verify(peerPub, transcript, resp.TranscriptSig) {
		return fmt.Errorf("responder transcript signature invalid")
	}

	// Step 6 — send confirm.
	ownTranscriptSig := crypto.Sign(localPriv, transcript)
	confirmPayload := handshakeConfirmPayload{
		EphemeralPubKey: base64.StdEncoding.EncodeToString(ephPub),
		Nonce:           base64.StdEncoding.EncodeToString(nonceInit),
		ProtocolVersion: 1,
		Role:            "confirm",
		TranscriptSig:   ownTranscriptSig,
	}
	if err := s.Send(protocol.TypeHandshakeInit, confirmPayload, localFP, localPriv); err != nil {
		return fmt.Errorf("send HANDSHAKE_INIT confirm: %w", err)
	}

	// Step 9 — derive session keys.
	shared, err := x25519DH(ephPriv, peerEphPub)
	if err != nil {
		return fmt.Errorf("x25519 DH: %w", err)
	}
	s.Keys = crypto.DeriveSessionKeys(shared, nonceInit, nonceResp, localFP, s.PeerFP, true)
	s.Handshaked = true
	return nil
}

// PerformHandshakeResponder runs the responder side.
// If firstEnv is non-nil it is used as the already-consumed HANDSHAKE_INIT
// (e.g. when the server routing loop already read it). Otherwise the function
// reads the first HANDSHAKE_INIT from the session itself.
func PerformHandshakeResponder(
	s *Session,
	localFP string,
	localPriv ed25519.PrivateKey,
	contacts ContactReader,
	firstEnv *protocol.Envelope,
) error {
	var env *protocol.Envelope
	if firstEnv != nil {
		env = firstEnv
	} else {
		var err error
		env, err = s.Recv()
		if err != nil {
			return fmt.Errorf("recv HANDSHAKE_INIT: %w", err)
		}
	}
	if env.Type != protocol.TypeHandshakeInit {
		return fmt.Errorf("expected HANDSHAKE_INIT, got %s", env.Type)
	}

	var init protocol.HandshakeInitPayload
	if err := json.Unmarshal(env.Payload, &init); err != nil {
		return fmt.Errorf("unmarshal HANDSHAKE_INIT: %w", err)
	}

	peerEphPub, err := base64.StdEncoding.DecodeString(init.EphemeralPubKey)
	if err != nil {
		return fmt.Errorf("decode initiator ephemeral pubkey: %w", err)
	}
	nonceInit, err := base64.StdEncoding.DecodeString(init.Nonce)
	if err != nil {
		return fmt.Errorf("decode initiator nonce: %w", err)
	}

	// Step 3 — generate own ephemeral key + nonce.
	ephPriv, ephPub, err := generateX25519()
	if err != nil {
		return fmt.Errorf("generate ephemeral key: %w", err)
	}
	nonceResp := make([]byte, 32)
	if _, err := rand.Read(nonceResp); err != nil {
		return fmt.Errorf("generate nonce: %w", err)
	}

	// Step 4 — build transcript and sign.
	transcript := crypto.BuildTranscript(
		s.PeerFP, localFP,
		peerEphPub, ephPub,
		nonceInit, nonceResp,
	)
	transcriptSig := crypto.Sign(localPriv, transcript)

	// Send HANDSHAKE_RESP.
	resp := protocol.HandshakeRespPayload{
		EphemeralPubKey: base64.StdEncoding.EncodeToString(ephPub),
		Nonce:           base64.StdEncoding.EncodeToString(nonceResp),
		TranscriptSig:   transcriptSig,
	}
	if err := s.Send(protocol.TypeHandshakeResp, resp, localFP, localPriv); err != nil {
		return fmt.Errorf("send HANDSHAKE_RESP: %w", err)
	}

	// Step 7 — receive HANDSHAKE_INIT confirm.
	confirmEnv, err := s.Recv()
	if err != nil {
		return fmt.Errorf("recv confirm: %w", err)
	}
	if confirmEnv.Type != protocol.TypeHandshakeInit {
		return fmt.Errorf("expected HANDSHAKE_INIT confirm, got %s", confirmEnv.Type)
	}

	var confirm handshakeConfirmPayload
	if err := json.Unmarshal(confirmEnv.Payload, &confirm); err != nil {
		return fmt.Errorf("unmarshal confirm: %w", err)
	}
	if confirm.Role != "confirm" {
		return fmt.Errorf("expected role=confirm, got %q", confirm.Role)
	}

	// Verify initiator transcript sig.
	peerPub := resolvePeerPub(s, contacts)
	if peerPub == nil {
		return fmt.Errorf("peer public key unknown; cannot verify handshake")
	}
	if !crypto.Verify(peerPub, transcript, confirm.TranscriptSig) {
		return fmt.Errorf("initiator transcript signature invalid")
	}

	// Step 9 — derive session keys.
	shared, err := x25519DH(ephPriv, peerEphPub)
	if err != nil {
		return fmt.Errorf("x25519 DH: %w", err)
	}
	s.Keys = crypto.DeriveSessionKeys(shared, nonceInit, nonceResp, s.PeerFP, localFP, false)
	s.Handshaked = true
	return nil
}

// resolvePeerPub returns the peer's public key from session or contacts.
func resolvePeerPub(s *Session, contacts ContactReader) ed25519.PublicKey {
	if contacts != nil {
		if pub, ok := contacts.LookupPubKey(s.PeerFP); ok {
			return pub
		}
	}
	return s.PeerPubKey
}

// generateX25519 generates an ephemeral X25519 key pair.
func generateX25519() (priv []byte, pub []byte, err error) {
	priv = make([]byte, 32)
	if _, err = rand.Read(priv); err != nil {
		return
	}
	pub, err = gocrypto.X25519(priv, gocrypto.Basepoint)
	return
}

// x25519DH performs X25519 Diffie-Hellman.
func x25519DH(priv, peerPub []byte) ([]byte, error) {
	return gocrypto.X25519(priv, peerPub)
}
