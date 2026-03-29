package crypto

import (
	"crypto/sha256"
	"encoding/binary"
	"io"

	"golang.org/x/crypto/hkdf"
)

// SessionKeys holds the four derived values for one direction of a session.
type SessionKeys struct {
	KeyTX   []byte // 32 bytes — AES-256 key, outbound
	KeyRX   []byte // 32 bytes — AES-256 key, inbound
	NonceTX []byte // 12 bytes — GCM nonce base, outbound
	NonceRX []byte // 12 bytes — GCM nonce base, inbound
}

// DeriveSessionKeys runs HKDF-SHA256 over the X25519 shared secret.
func DeriveSessionKeys(
	sharedSecret []byte,
	nonceInit, nonceResp []byte,
	initiatorFP, responderFP string,
	initiator bool,
) SessionKeys {
	// salt = nonceInit XOR nonceResp
	salt := make([]byte, len(nonceInit))
	for i := range nonceInit {
		salt[i] = nonceInit[i] ^ nonceResp[i]
	}

	infoBase := "CISC468-SESSION-V1" + initiatorFP + responderFP

	expand := func(info string, length int) []byte {
		r := hkdf.New(sha256.New, sharedSecret, salt, []byte(info))
		out := make([]byte, length)
		io.ReadFull(r, out)
		return out
	}

	keyTX := expand(infoBase+"TX", 32)
	keyRX := expand(infoBase+"RX", 32)
	nonceTX := expand(infoBase+"NTX", 12)
	nonceRX := expand(infoBase+"NRX", 12)

	if !initiator {
		// From responder's perspective, TX and RX are swapped.
		keyTX, keyRX = keyRX, keyTX
		nonceTX, nonceRX = nonceRX, nonceTX
	}

	return SessionKeys{
		KeyTX:   keyTX,
		KeyRX:   keyRX,
		NonceTX: nonceTX,
		NonceRX: nonceRX,
	}
}

// BuildTranscript constructs the bytes that both sides sign during the
// application-layer handshake.
func BuildTranscript(
	initiatorFP, responderFP string,
	ephemeralInit, ephemeralResp []byte,
	nonceInit, nonceResp []byte,
) []byte {
	var out []byte
	out = append(out, []byte("CISC468-HANDSHAKE-V1")...)
	out = append(out, []byte(initiatorFP)...)
	out = append(out, []byte(responderFP)...)
	out = append(out, ephemeralInit...)
	out = append(out, ephemeralResp...)
	out = append(out, nonceInit...)
	out = append(out, nonceResp...)
	var version [4]byte
	binary.BigEndian.PutUint32(version[:], 1)
	out = append(out, version[:]...)
	return out
}

// ChunkNonce derives the per-chunk nonce from a base nonce and chunk index.
// nonce_for_chunk = nonceBase XOR (chunkIndex as uint64 big-endian, zero-padded to 12 bytes)
func ChunkNonce(nonceBase []byte, chunkIndex uint64) []byte {
	result := make([]byte, 12)
	copy(result, nonceBase)
	// Encode chunkIndex as big-endian uint64 (8 bytes), XOR into last 8 bytes of the 12-byte nonce.
	var indexBytes [8]byte
	binary.BigEndian.PutUint64(indexBytes[:], chunkIndex)
	for i, b := range indexBytes {
		result[4+i] ^= b
	}
	return result
}

// BuildChunkAAD returns the AAD bytes for a given chunk.
// Format: "<file_id>:<chunk_index>:<total_chunks>:<message_id>"
func BuildChunkAAD(fileID string, chunkIndex, totalChunks uint64, messageID string) []byte {
	aad := fileID + ":" +
		uint64ToString(chunkIndex) + ":" +
		uint64ToString(totalChunks) + ":" +
		messageID
	return []byte(aad)
}

func uint64ToString(n uint64) string {
	if n == 0 {
		return "0"
	}
	buf := make([]byte, 20)
	pos := len(buf)
	for n > 0 {
		pos--
		buf[pos] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[pos:])
}
