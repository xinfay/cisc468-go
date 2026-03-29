package protocol

import (
	"bytes"
	"encoding/binary"
	"io"
	"math/rand"
	"testing"
)

// 1. Round-trip a random 1 KB payload.
func TestFrameRoundTrip(t *testing.T) {
	payload := make([]byte, 1024)
	rand.Read(payload)

	var buf bytes.Buffer
	if err := WriteFrame(&buf, payload); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	got, err := ReadFrame(&buf)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("round-trip mismatch")
	}
}

// 2. Zero-length payload.
func TestFrameZeroLength(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, []byte{}); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	got, err := ReadFrame(&buf)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("expected empty slice, got len=%d", len(got))
	}
}

// 3. Frame with prefix exactly equal to MaxFrameSize must succeed.
func TestFrameExactlyMaxSize(t *testing.T) {
	payload := make([]byte, MaxFrameSize)
	var buf bytes.Buffer
	if err := WriteFrame(&buf, payload); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	got, err := ReadFrame(&buf)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if len(got) != MaxFrameSize {
		t.Fatalf("expected %d bytes, got %d", MaxFrameSize, len(got))
	}
}

// 4. Frame whose prefix claims MaxFrameSize+1 must return ErrFrameTooLarge.
func TestFrameOverMaxSize(t *testing.T) {
	var buf bytes.Buffer
	// Write just the 4-byte length prefix claiming MaxFrameSize+1.
	_ = binary.Write(&buf, binary.BigEndian, uint32(MaxFrameSize+1))

	_, err := ReadFrame(&buf)
	if err != ErrFrameTooLarge {
		t.Fatalf("expected ErrFrameTooLarge, got %v", err)
	}
}

// 5. Truncated stream must return a non-nil error.
func TestFrameTruncated(t *testing.T) {
	// Write a 4-byte length claiming 10 bytes, then only 2 bytes of body.
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, uint32(10))
	buf.Write([]byte{0x01, 0x02})

	_, err := ReadFrame(&buf)
	if err == nil {
		t.Fatal("expected error for truncated stream, got nil")
	}
	if err == io.EOF {
		// io.ReadFull returns io.ErrUnexpectedEOF for partial reads
		t.Fatal("got bare io.EOF; ReadFrame should return io.ErrUnexpectedEOF")
	}
}
