package network

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"

	"github.com/xinfay/cisc468-go/internal/crypto"
	"github.com/xinfay/cisc468-go/internal/protocol"
)

// Server listens for incoming TLS connections.
type Server struct {
	DataDir   string
	LocalFP   string
	LocalPriv ed25519.PrivateKey
	LocalPub  ed25519.PublicKey

	OnContactRequest func(sess *Session, fp, pubkeyBase64 string) bool
	OnFileRequest    func(sess *Session, fileID string) bool
	OnListFiles      func(sess *Session) []protocol.FileEntry
	OnHello          func(sess *Session, payload protocol.HelloPayload)
}

// ListenAndServe starts the TLS listener on addr.
func (srv *Server) ListenAndServe(addr string) (cancel func(), err error) {
	cert, err := LoadOrCreateTLSCert(srv.DataDir)
	if err != nil {
		return nil, fmt.Errorf("load tls cert: %w", err)
	}

	ln, err := tls.Listen("tcp", addr, ServerTLSConfig(cert))
	if err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}

	ctx, cancelCtx := context.WithCancel(context.Background())

	go func() {
		defer ln.Close()
		for {
			conn, err := ln.Accept()
			if err != nil {
				select {
				case <-ctx.Done():
					return
				default:
					continue
				}
			}
			go srv.handle(conn)
		}
	}()

	return func() { cancelCtx(); ln.Close() }, nil
}

func (srv *Server) handle(conn net.Conn) {
	sess := NewSession(conn)
	defer func() {
		if r := recover(); r != nil {
			sess.Close()
		}
	}()

	// Send own HELLO.
	if err := srv.sendHello(sess); err != nil {
		sess.Close()
		return
	}

	// Receive peer HELLO.
	env, err := sess.Recv()
	if err != nil || env.Type != protocol.TypeHello {
		sess.SendError(protocol.ErrAuthFailed, "expected HELLO", "", srv.LocalFP, srv.LocalPriv)
		sess.Close()
		return
	}

	var hello protocol.HelloPayload
	if err := json.Unmarshal(env.Payload, &hello); err != nil {
		sess.SendError(protocol.ErrMissingField, "bad HELLO payload", env.ID, srv.LocalFP, srv.LocalPriv)
		sess.Close()
		return
	}

	pub, err := crypto.PubKeyFromBase64(hello.PubKey)
	if err != nil {
		sess.SendError(protocol.ErrAuthFailed, "invalid pubkey", env.ID, srv.LocalFP, srv.LocalPriv)
		sess.Close()
		return
	}
	sess.PeerFP = hello.Fingerprint
	sess.PeerPubKey = pub

	if srv.OnHello != nil {
		srv.OnHello(sess, hello)
	}

	// Route subsequent messages.
	for {
		env, err := sess.Recv()
		if err != nil {
			sess.SendError(protocol.ErrInternal, err.Error(), "", srv.LocalFP, srv.LocalPriv)
			sess.Close()
			return
		}

		switch env.Type {
		case protocol.TypeContactRequest:
			var p protocol.ContactPayload
			json.Unmarshal(env.Payload, &p)
			accept := false
			if srv.OnContactRequest != nil {
				accept = srv.OnContactRequest(sess, p.Fingerprint, p.PubKey)
			}
			if accept {
				sess.Send(protocol.TypeContactAccept, protocol.ContactPayload{
					Fingerprint: srv.LocalFP,
					PubKey:      crypto.PubKeyToBase64(srv.LocalPub),
				}, srv.LocalFP, srv.LocalPriv)
			} else {
				sess.SendError(protocol.ErrConsentDenied, "contact request denied", env.ID, srv.LocalFP, srv.LocalPriv)
			}

		case protocol.TypeFileRequest:
			var p protocol.FileRequestPayload
			json.Unmarshal(env.Payload, &p)
			approve := false
			if srv.OnFileRequest != nil {
				approve = srv.OnFileRequest(sess, p.FileID)
			}
			if approve {
				sess.Send(protocol.TypeFileApprove, protocol.FileApprovePayload{FileID: p.FileID}, srv.LocalFP, srv.LocalPriv)
			} else {
				sess.Send(protocol.TypeFileDeny, protocol.FileDenyPayload{FileID: p.FileID, Reason: "denied"}, srv.LocalFP, srv.LocalPriv)
			}

		case protocol.TypeListFilesRequest:
			var entries []protocol.FileEntry
			if srv.OnListFiles != nil {
				entries = srv.OnListFiles(sess)
			}
			sess.Send(protocol.TypeListFilesResponse, protocol.ListFilesResponsePayload{
				Files: entries,
			}, srv.LocalFP, srv.LocalPriv)

		case protocol.TypeHandshakeInit:
			if err := PerformHandshakeResponder(sess, srv.LocalFP, srv.LocalPriv, nil, env); err != nil {
				sess.SendError(protocol.ErrAuthFailed, err.Error(), env.ID, srv.LocalFP, srv.LocalPriv)
				sess.Close()
				return
			}

		default:
			// Unhandled types are silently accepted; callers can add more routing.
		}
	}
}

func (srv *Server) sendHello(sess *Session) error {
	return sess.Send(protocol.TypeHello, protocol.HelloPayload{
		Fingerprint:     srv.LocalFP,
		PubKey:          crypto.PubKeyToBase64(srv.LocalPub),
		Capabilities:    []string{},
		Port:            0,
		ProtocolVersion: 1,
	}, srv.LocalFP, srv.LocalPriv)
}
