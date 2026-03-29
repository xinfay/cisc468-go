package protocol

import (
	"encoding/binary"
	"errors"
	"io"
)

// ErrFrameTooLarge is returned when a frame prefix exceeds MaxFrameSize.
var ErrFrameTooLarge = errors.New("frame exceeds MaxFrameSize")

// WriteFrame writes a length-prefixed frame to w.
func WriteFrame(w io.Writer, data []byte) error {
	if len(data) > int(MaxFrameSize) {
		return ErrFrameTooLarge
	}
	length := uint32(len(data))
	if err := binary.Write(w, binary.BigEndian, length); err != nil {
		return err
	}
	_, err := w.Write(data)
	return err
}

// ReadFrame reads one length-prefixed frame from r.
// Returns ErrFrameTooLarge if the prefix exceeds MaxFrameSize.
func ReadFrame(r io.Reader) ([]byte, error) {
	var length uint32
	if err := binary.Read(r, binary.BigEndian, &length); err != nil {
		return nil, err
	}
	if length > MaxFrameSize {
		return nil, ErrFrameTooLarge
	}
	if length == 0 {
		return []byte{}, nil
	}
	buf := make([]byte, length)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}
