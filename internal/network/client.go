package network

import (
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"fmt"

	"github.com/xinfay/cisc468-go/internal/crypto"
	"github.com/xinfay/cisc468-go/internal/protocol"
)

// Dial establishes a TLS connection to addr and performs the HELLO exchange.
func Dial(
	addr string,
	localFP string,
	localPriv ed25519.PrivateKey,
	localPub ed25519.PublicKey,
	localPort int,
) (*Session, error) {
	conn, err := tls.Dial("tcp", addr, ClientTLSConfig())
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", addr, err)
	}

	sess := NewSession(conn)

	// Receive server HELLO first.
	env, err := sess.Recv()
	if err != nil || env.Type != protocol.TypeHello {
		sess.Close()
		return nil, fmt.Errorf("expected HELLO from server, got %v (err: %v)", env, err)
	}

	var peerHello protocol.HelloPayload
	if err := json.Unmarshal(env.Payload, &peerHello); err != nil {
		sess.Close()
		return nil, fmt.Errorf("bad HELLO payload: %w", err)
	}

	pub, err := crypto.PubKeyFromBase64(peerHello.PubKey)
	if err != nil {
		sess.Close()
		return nil, fmt.Errorf("invalid peer pubkey: %w", err)
	}
	sess.PeerFP = peerHello.Fingerprint
	sess.PeerPubKey = pub

	// Send our HELLO.
	if err := sess.Send(protocol.TypeHello, protocol.HelloPayload{
		Fingerprint:     localFP,
		PubKey:          crypto.PubKeyToBase64(localPub),
		Capabilities:    []string{},
		Port:            localPort,
		ProtocolVersion: 1,
	}, localFP, localPriv); err != nil {
		sess.Close()
		return nil, fmt.Errorf("send HELLO: %w", err)
	}

	return sess, nil
}
