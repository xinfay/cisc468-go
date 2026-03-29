package protocol

import "encoding/json"

// Envelope wraps every JSON message.
type Envelope struct {
	V       int             `json:"v"`
	Type    string          `json:"type"`
	ID      string          `json:"id"`
	From    string          `json:"from"`
	Payload json.RawMessage `json:"payload"`
	Sig     string          `json:"sig,omitempty"`
}

// Message type constants.
const (
	TypeHello             = "HELLO"
	TypeContactRequest    = "CONTACT_REQUEST"
	TypeContactAccept     = "CONTACT_ACCEPT"
	TypeHandshakeInit     = "HANDSHAKE_INIT"
	TypeHandshakeResp     = "HANDSHAKE_RESP"
	TypeListFilesRequest  = "LIST_FILES_REQUEST"
	TypeListFilesResponse = "LIST_FILES_RESPONSE"
	TypeFileRequest       = "FILE_REQUEST"
	TypeFileApprove       = "FILE_APPROVE"
	TypeFileDeny          = "FILE_DENY"
	TypeTransferStart     = "TRANSFER_START"
	TypeChunk             = "CHUNK"
	TypeTransferDone      = "TRANSFER_DONE"
	TypeKeyRotateNotice   = "KEY_ROTATE_NOTICE"
	TypeError             = "ERROR"
)

// Error code constants.
const (
	ErrUnknownPeer         = "ERR_UNKNOWN_PEER"
	ErrAuthFailed          = "ERR_AUTH_FAILED"
	ErrInvalidSignature    = "ERR_INVALID_SIGNATURE"
	ErrHashMismatch        = "ERR_HASH_MISMATCH"
	ErrFileNotFound        = "ERR_FILE_NOT_FOUND"
	ErrConsentDenied       = "ERR_CONSENT_DENIED"
	ErrReplayDetected      = "ERR_REPLAY_DETECTED"
	ErrCodeFrameTooLarge   = "ERR_FRAME_TOO_LARGE"
	ErrUnknownVersion      = "ERR_UNKNOWN_VERSION"
	ErrUnknownType         = "ERR_UNKNOWN_TYPE"
	ErrMissingField        = "ERR_MISSING_FIELD"
	ErrKeyRotationRequired = "ERR_KEY_ROTATION_REQUIRED"
	ErrInternal            = "ERR_INTERNAL"
)

// MaxFrameSize is the maximum allowed frame payload size.
const MaxFrameSize = 4 * 1024 * 1024 // 4 MB

// Payload structs.

// HelloPayload is the payload for HELLO messages.
type HelloPayload struct {
	Fingerprint     string   `json:"fingerprint"`
	PubKey          string   `json:"pubkey"`
	Capabilities    []string `json:"capabilities"`
	Port            int      `json:"port"`
	ProtocolVersion int      `json:"protocol_version"`
}

// ContactPayload is the payload for CONTACT_REQUEST / CONTACT_ACCEPT.
type ContactPayload struct {
	Fingerprint string `json:"fingerprint"`
	PubKey      string `json:"pubkey"`
}

// HandshakeInitPayload is the payload for HANDSHAKE_INIT.
type HandshakeInitPayload struct {
	EphemeralPubKey string `json:"ephemeral_pubkey"`
	Nonce           string `json:"nonce"`
	ProtocolVersion int    `json:"protocol_version"`
}

// HandshakeRespPayload is the payload for HANDSHAKE_RESP.
type HandshakeRespPayload struct {
	EphemeralPubKey string `json:"ephemeral_pubkey"`
	Nonce           string `json:"nonce"`
	TranscriptSig   string `json:"transcript_sig"`
}

// FileEntry is a single file in a LIST_FILES_RESPONSE.
type FileEntry struct {
	FileID            string `json:"file_id"`
	Filename          string `json:"filename"`
	Size              int64  `json:"size"`
	Cached            bool   `json:"cached"`
	OriginalOwner     string `json:"original_owner"`
	ManifestAvailable bool   `json:"manifest_available"`
}

// ListFilesResponsePayload is the payload for LIST_FILES_RESPONSE.
type ListFilesResponsePayload struct {
	Files []FileEntry `json:"files"`
}

// FileRequestPayload is the payload for FILE_REQUEST.
type FileRequestPayload struct {
	FileID             string `json:"file_id"`
	RequestedFromOwner string `json:"requested_from_owner"`
}

// FileApprovePayload is the payload for FILE_APPROVE.
type FileApprovePayload struct {
	FileID string `json:"file_id"`
}

// FileDenyPayload is the payload for FILE_DENY.
type FileDenyPayload struct {
	FileID string `json:"file_id"`
	Reason string `json:"reason"`
}

// Manifest is embedded in TRANSFER_START and stored on disk.
type Manifest struct {
	FileID        string `json:"file_id"`
	Filename      string `json:"filename"`
	Size          int64  `json:"size"`
	Timestamp     string `json:"timestamp"`
	SHA256Hex     string `json:"sha256_hex"`
	OriginalOwner string `json:"original_owner"`
}

// TransferStartPayload is the payload for TRANSFER_START.
type TransferStartPayload struct {
	FileID      string    `json:"file_id"`
	Filename    string    `json:"filename"`
	Size        int64     `json:"size"`
	TotalChunks int       `json:"total_chunks"`
	Manifest    *Manifest `json:"manifest,omitempty"`
	ManifestSig string    `json:"manifest_sig,omitempty"`
}

// ChunkPayload is the payload for CHUNK.
type ChunkPayload struct {
	FileID string `json:"file_id"`
	Index  uint64 `json:"index"`
	Total  uint64 `json:"total"`
	Data   string `json:"data"`
	Nonce  string `json:"nonce"`
	AAD    string `json:"aad"`
}

// TransferDonePayload is the payload for TRANSFER_DONE.
type TransferDonePayload struct {
	FileID string `json:"file_id"`
}

// KeyRotatePayload is the payload for KEY_ROTATE_NOTICE.
type KeyRotatePayload struct {
	OldFingerprint string `json:"old_fingerprint"`
	NewFingerprint string `json:"new_fingerprint"`
	NewPubKey      string `json:"new_pubkey"`
	Timestamp      string `json:"timestamp"`
}

// ErrorPayload is the payload for ERROR messages.
type ErrorPayload struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	RefID   string `json:"ref_id,omitempty"`
}

var knownTypes = map[string]bool{
	TypeHello:             true,
	TypeContactRequest:    true,
	TypeContactAccept:     true,
	TypeHandshakeInit:     true,
	TypeHandshakeResp:     true,
	TypeListFilesRequest:  true,
	TypeListFilesResponse: true,
	TypeFileRequest:       true,
	TypeFileApprove:       true,
	TypeFileDeny:          true,
	TypeTransferStart:     true,
	TypeChunk:             true,
	TypeTransferDone:      true,
	TypeKeyRotateNotice:   true,
	TypeError:             true,
}

// KnownMessageType returns true if t is a valid protocol message type.
func KnownMessageType(t string) bool {
	return knownTypes[t]
}
