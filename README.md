# CISC 468 — Peer-to-Peer Secure File Sharing (Go Client)

A peer-to-peer encrypted file-sharing tool built for CISC 468.
Supports mDNS discovery, mutual authentication, encrypted transfers, offline relay, and key rotation.
Designed to interoperate with the Python reference client via a shared protocol spec.

## Build

```bash
cd cisc468-go
go mod tidy
go build -o cisc468 ./cmd/cisc468
```

## Run tests

```bash
# Unit tests
go test ./...

# Integration tests
go test -tags integration ./cmd/cisc468/...
```

## Basic usage (two-machine scenario)

```bash
# Machine A
./cisc468 serve
./cisc468 share /path/to/secret.pdf
# prints: file_id = <hex>

# Machine B
./cisc468 discover
./cisc468 add-contact <machine-A-ip>:12345
# prints A's fingerprint — verify it with A out-of-band, then confirm
./cisc468 list-files <machine-A-ip>:12345
./cisc468 request-file <machine-A-ip>:12345 <file_id>
```

### Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--data-dir` | `~/.cisc468` | Data directory for keys, certs, stores |
| `--port` | `0` (random) | Listen port for `serve` |
| `--out` | filename from manifest | Output path for `request-file` |

### Commands

| Command | Description |

| `serve` | Start the server (interactive approve/deny) |
| `discover` | Scan LAN for peers via mDNS |
| `add-contact <host:port>` | Connect to peer and exchange contacts |
| `list-contacts` | Print all contacts |
| `verify-contact <fingerprint>` | Mark a contact as verified |
| `share <path>` | Add file to share index |
| `unshare <file_id>` | Remove file from share index |
| `list-files <host:port>` | List peer's available files |
| `request-file <host:port> <file_id>` | Download file from peer |
| `rotate-key` | Generate new identity key and notify contacts |

## Key rotation

```bash
./cisc468 rotate-key
# prints old and new fingerprint
# contacts who were online are notified automatically
# offline contacts are flagged — they must re-run add-contact or verify-contact
```

## Protocol interoperability notes

### mDNS service type

`_cisc468._tcp`

Service name is the first 16 hex characters of the fingerprint.
TXT record includes `fingerprint=<full 64-char hex fingerprint>`.

### Fingerprint derivation

```
fingerprint = hex( sha256( raw_ed25519_public_key_bytes ) )
```

Result is a 64-character lowercase hex string.

### Frame format

```
[ 4 bytes: big-endian uint32 length ] [ length bytes: UTF-8 JSON ]
```

Maximum frame size: 4 MB (4 194 304 bytes).

### Envelope wire format

Every message is a JSON object with these fields, serialised with sorted keys:

```json
{
  "from":    "<64-char hex fingerprint>",
  "id":      "<uuid>",
  "payload": { ... },
  "sig":     "<base64 ed25519 signature>",
  "type":    "<MESSAGE_TYPE>",
  "v":       1
}
```

### Signature computation

The signature covers the **canonical envelope** — all fields except `sig`, serialised as JSON with Go's default struct key order:

```json
{"v":1,"type":"...","id":"...","from":"...","payload":{...}}
```

`sig = base64( ed25519_sign( private_key, canonical_json_bytes ) )`

Signature-required types: `HELLO`, `CONTACT_REQUEST`, `CONTACT_ACCEPT`, `HANDSHAKE_INIT`, `HANDSHAKE_RESP`, `KEY_ROTATE_NOTICE`, `TRANSFER_START`.

### Handshake transcript construction

Both sides build a transcript for mutual authentication:

```
transcript = "CISC468-HANDSHAKE-V1"
           + initiator_fingerprint (64 hex chars)
           + responder_fingerprint (64 hex chars)
           + initiator_ephemeral_x25519_pubkey (32 bytes)
           + responder_ephemeral_x25519_pubkey (32 bytes)
           + initiator_nonce (32 bytes)
           + responder_nonce (32 bytes)
           + protocol_version (4 bytes, big-endian uint32 = 1)
```

Each side signs this transcript with their Ed25519 identity key.

### HKDF label strings and salt derivation

```
salt = initiator_nonce XOR responder_nonce
info_base = "CISC468-SESSION-V1" + initiator_fingerprint + responder_fingerprint
```

Four values are derived via HKDF-SHA256(shared_secret, salt, info):

| Label | Length | Purpose |
|-------|--------|---------|
| `info_base + "TX"` | 32 bytes | AES-256-GCM key (initiator → responder) |
| `info_base + "RX"` | 32 bytes | AES-256-GCM key (responder → initiator) |
| `info_base + "NTX"` | 12 bytes | GCM nonce base (initiator → responder) |
| `info_base + "NRX"` | 12 bytes | GCM nonce base (responder → initiator) |

The responder swaps TX/RX so both sides agree.

### Chunk encryption

Each file chunk is encrypted with AES-256-GCM using session keys.

**Nonce derivation:**
```
chunk_nonce = nonce_base XOR pad_left(chunk_index_as_uint64_big_endian, 12)
```
XOR is applied to the last 8 bytes of the 12-byte nonce base.

**Chunk AAD format:**
```
"<file_id>:<chunk_index>:<total_chunks>:<message_id>"
```

Chunk size: 512 KB (524 288 bytes).

### Manifest canonical JSON field order

For cross-language signature compatibility, the manifest is serialised with **alphabetically sorted keys**:

```json
{
  "file_id": "...",
  "filename": "...",
  "original_owner": "...",
  "sha256_hex": "...",
  "size": 12345,
  "timestamp": "2025-01-01T00:00:00Z"
}
```

`manifest_sig = base64( ed25519_sign( owner_private_key, canonical_manifest_json ) )`

### Identity key storage

- Ed25519 seed encrypted with AES-256-GCM using Argon2id-derived key
- Salt: 32 random bytes
- Argon2id params: time=3, memory=64 MB, threads=4, key_len=32
- Files: `identity.key` (nonce || ciphertext), `identity.key.meta` (JSON with base64 salt + base64 pubkey)

### Contact storage

- Contacts JSON encrypted with AES-256-GCM
- Files: `contacts.json.enc` (ciphertext), `contacts.json.meta` (JSON with base64 nonce)

### Received file storage

- Each file: `files/<file_id>.enc` (ciphertext), `files/<file_id>.meta` (JSON with base64 nonce + metadata)
- Share index: `share_index.json` (plaintext JSON, maps file_id → SharedFile)
