package network

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"sync"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/xinfay/cisc468-go/internal/crypto"
	"github.com/xinfay/cisc468-go/internal/protocol"
)

var hexFP = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ErrReplayDetected is returned when a duplicate message ID is received.
var ErrReplayDetected = errors.New("replay detected: duplicate message id")

// Session holds all state for one peer connection.
type Session struct {
	Conn       net.Conn
	PeerFP     string
	PeerPubKey ed25519.PublicKey
	Keys       crypto.SessionKeys
	Handshaked bool

	seenIDs map[string]struct{}
	mu      sync.Mutex
}

// NewSession wraps an established connection.
func NewSession(conn net.Conn) *Session {
	return &Session{
		Conn:    conn,
		seenIDs: make(map[string]struct{}),
	}
}

// canonicalEnvelope is a struct whose fields are serialised in the exact order
// required by both sides for signature verification.
type canonicalEnvelope struct {
	V       int             `json:"v"`
	Type    string          `json:"type"`
	ID      string          `json:"id"`
	From    string          `json:"from"`
	Payload json.RawMessage `json:"payload"`
}

// Send marshals payload into a signed Envelope and writes it to the connection.
func (s *Session) Send(
	msgType string,
	payload interface{},
	localFP string,
	localPriv ed25519.PrivateKey,
) error {
	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal payload: %w", err)
	}

	id := uuid.New().String()

	ce := canonicalEnvelope{
		V:       1,
		Type:    msgType,
		ID:      id,
		From:    localFP,
		Payload: json.RawMessage(rawPayload),
	}

	canonical, err := json.Marshal(ce)
	if err != nil {
		return fmt.Errorf("marshal canonical: %w", err)
	}

	sig := crypto.Sign(localPriv, canonical)

	env := protocol.Envelope{
		V:       1,
		Type:    msgType,
		ID:      id,
		From:    localFP,
		Payload: json.RawMessage(rawPayload),
		Sig:     sig,
	}

	frame, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("marshal envelope: %w", err)
	}

	return protocol.WriteFrame(s.Conn, frame)
}

// sigRequiredTypes are message types that must carry a valid signature.
var sigRequiredTypes = map[string]bool{
	protocol.TypeHello:           true,
	protocol.TypeContactRequest:  true,
	protocol.TypeContactAccept:   true,
	protocol.TypeHandshakeInit:   true,
	protocol.TypeHandshakeResp:   true,
	protocol.TypeKeyRotateNotice: true,
	protocol.TypeTransferStart:   true,
}

// Recv reads one frame, validates it, and returns the Envelope.
func (s *Session) Recv() (*protocol.Envelope, error) {
	data, err := protocol.ReadFrame(s.Conn)
	if err != nil {
		return nil, err // includes ErrFrameTooLarge
	}

	if !utf8.Valid(data) {
		return nil, fmt.Errorf("frame is not valid UTF-8")
	}

	var env protocol.Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, fmt.Errorf("unmarshal envelope: %w", err)
	}

	if env.V != 1 {
		return nil, fmt.Errorf("unsupported protocol version: %d", env.V)
	}

	if !protocol.KnownMessageType(env.Type) {
		return nil, fmt.Errorf("unknown message type: %q", env.Type)
	}

	if env.ID == "" {
		return nil, fmt.Errorf("missing message id")
	}

	if !hexFP.MatchString(env.From) {
		return nil, fmt.Errorf("invalid from field: %q", env.From)
	}

	s.mu.Lock()
	_, seen := s.seenIDs[env.ID]
	if seen {
		s.mu.Unlock()
		return nil, fmt.Errorf("ERROR: replay detected — message id %s was already received in this session", env.ID)
	}
	s.seenIDs[env.ID] = struct{}{}
	s.mu.Unlock()

	if err := validatePayloadFields(&env); err != nil {
		return nil, err
	}

	// Signature verification.
	if s.PeerPubKey != nil || sigRequiredTypes[env.Type] {
		if sigRequiredTypes[env.Type] && env.Sig == "" {
			return nil, fmt.Errorf("missing required signature for type %s", env.Type)
		}
		if env.Sig != "" && s.PeerPubKey != nil {
			ce := canonicalEnvelope{
				V:       env.V,
				Type:    env.Type,
				ID:      env.ID,
				From:    env.From,
				Payload: env.Payload,
			}
			canonical, err := json.Marshal(ce)
			if err != nil {
				return nil, fmt.Errorf("marshal for verify: %w", err)
			}
			if !crypto.Verify(s.PeerPubKey, canonical, env.Sig) {
				return nil, fmt.Errorf("ERROR: signature verification failed for message id %s from %s", env.ID, env.From)
			}
		}
	}

	return &env, nil
}

// SendError sends a protocol ERROR message.
func (s *Session) SendError(code, message, refID string, localFP string, localPriv ed25519.PrivateKey) {
	_ = s.Send(protocol.TypeError, protocol.ErrorPayload{
		Code:    code,
		Message: message,
		RefID:   refID,
	}, localFP, localPriv)
}

// Close closes the underlying connection.
func (s *Session) Close() {
	s.Conn.Close()
}

// validatePayloadFields checks that required fields are present for each type.
func validatePayloadFields(env *protocol.Envelope) error {
	switch env.Type {
	case protocol.TypeHello:
		var p protocol.HelloPayload
		if err := json.Unmarshal(env.Payload, &p); err != nil {
			return fmt.Errorf("invalid HELLO payload: %w", err)
		}
		if p.Fingerprint == "" || p.PubKey == "" {
			return fmt.Errorf("HELLO missing fingerprint or pubkey")
		}
	case protocol.TypeContactRequest, protocol.TypeContactAccept:
		var p protocol.ContactPayload
		if err := json.Unmarshal(env.Payload, &p); err != nil {
			return fmt.Errorf("invalid contact payload: %w", err)
		}
		if p.Fingerprint == "" || p.PubKey == "" {
			return fmt.Errorf("contact payload missing fingerprint or pubkey")
		}
	case protocol.TypeHandshakeInit:
		var p protocol.HandshakeInitPayload
		if err := json.Unmarshal(env.Payload, &p); err != nil {
			return fmt.Errorf("invalid HANDSHAKE_INIT payload: %w", err)
		}
		if p.EphemeralPubKey == "" || p.Nonce == "" {
			return fmt.Errorf("HANDSHAKE_INIT missing ephemeral_pubkey or nonce")
		}
	case protocol.TypeHandshakeResp:
		var p protocol.HandshakeRespPayload
		if err := json.Unmarshal(env.Payload, &p); err != nil {
			return fmt.Errorf("invalid HANDSHAKE_RESP payload: %w", err)
		}
		if p.EphemeralPubKey == "" || p.Nonce == "" || p.TranscriptSig == "" {
			return fmt.Errorf("HANDSHAKE_RESP missing required fields")
		}
	case protocol.TypeFileRequest:
		var p protocol.FileRequestPayload
		if err := json.Unmarshal(env.Payload, &p); err != nil {
			return fmt.Errorf("invalid FILE_REQUEST payload: %w", err)
		}
		if p.FileID == "" {
			return fmt.Errorf("FILE_REQUEST missing file_id")
		}
	case protocol.TypeError:
		var p protocol.ErrorPayload
		if err := json.Unmarshal(env.Payload, &p); err != nil {
			return fmt.Errorf("invalid ERROR payload: %w", err)
		}
		if p.Code == "" {
			return fmt.Errorf("ERROR missing code")
		}
	}
	return nil
}
