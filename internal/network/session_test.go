package network

import (
	"encoding/binary"
	"encoding/json"
	"net"
	"strings"
	"testing"

	"github.com/xinfay/cisc468-go/internal/protocol"
)

// sendFrames writes each frame to w sequentially in a goroutine, then closes w.
func sendFrames(w net.Conn, frames ...[]byte) {
	go func() {
		defer w.Close()
		for _, f := range frames {
			if err := protocol.WriteFrame(w, f); err != nil {
				return
			}
		}
	}()
}

// makeEnvelope builds a minimal valid envelope JSON for the given id.
func makeEnvelope(id string) []byte {
	env := map[string]interface{}{
		"v":       1,
		"type":    protocol.TypeListFilesRequest,
		"id":      id,
		"from":    strings.Repeat("a", 64),
		"payload": json.RawMessage(`{}`),
	}
	b, _ := json.Marshal(env)
	return b
}

// 1. Replay detection: same ID twice returns ErrReplayDetected on second call.
func TestReplayDetection(t *testing.T) {
	r, w := net.Pipe()
	defer r.Close()

	frame := makeEnvelope("fixed-id-replay")
	sendFrames(w, frame, frame)

	sess := NewSession(r)
	if _, err := sess.Recv(); err != nil {
		t.Fatalf("first Recv failed: %v", err)
	}
	_, err := sess.Recv()
	if err == nil {
		t.Fatal("expected error on replay, got nil")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "replay") && err != ErrReplayDetected {
		t.Fatalf("expected replay error, got: %v", err)
	}
}

// 2. Distinct IDs are both accepted.
func TestDistinctIDsAccepted(t *testing.T) {
	r, w := net.Pipe()
	defer r.Close()

	sendFrames(w, makeEnvelope("id-one"), makeEnvelope("id-two"))

	sess := NewSession(r)
	if _, err := sess.Recv(); err != nil {
		t.Fatalf("first Recv failed: %v", err)
	}
	if _, err := sess.Recv(); err != nil {
		t.Fatalf("second Recv failed: %v", err)
	}
}

// 3. Unknown version rejected.
func TestUnknownVersionRejected(t *testing.T) {
	r, w := net.Pipe()
	defer r.Close()

	env := map[string]interface{}{
		"v":       2,
		"type":    protocol.TypeListFilesRequest,
		"id":      "some-id",
		"from":    strings.Repeat("a", 64),
		"payload": json.RawMessage(`{}`),
	}
	b, _ := json.Marshal(env)
	sendFrames(w, b)

	sess := NewSession(r)
	_, err := sess.Recv()
	if err == nil {
		t.Fatal("expected error for unknown version, got nil")
	}
}

// 4. Unknown type rejected.
func TestUnknownTypeRejected(t *testing.T) {
	r, w := net.Pipe()
	defer r.Close()

	env := map[string]interface{}{
		"v":       1,
		"type":    "BOGUS",
		"id":      "some-id-2",
		"from":    strings.Repeat("a", 64),
		"payload": json.RawMessage(`{}`),
	}
	b, _ := json.Marshal(env)
	sendFrames(w, b)

	sess := NewSession(r)
	_, err := sess.Recv()
	if err == nil {
		t.Fatal("expected error for unknown type, got nil")
	}
}

// 5. Frame too large returns a non-nil error.
func TestFrameTooLarge(t *testing.T) {
	r, w := net.Pipe()
	defer r.Close()

	go func() {
		defer w.Close()
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(protocol.MaxFrameSize+1))
		w.Write(hdr[:])
	}()

	sess := NewSession(r)
	_, err := sess.Recv()
	if err == nil {
		t.Fatal("expected error for oversized frame, got nil")
	}
}
