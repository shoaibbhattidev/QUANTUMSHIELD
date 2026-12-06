# QUANTUMSHIELD Protocol v2 Envelope

Status: implementation on `security/rust-engine-hardening`; requires CI and independent review before release.

## Compatibility

Protocol v1 remains unchanged. Its packet bytes and existing encrypt/decrypt functions retain their v1 behavior. Protocol v2 is a signed envelope around a complete v1 encrypted packet; it does not reinterpret or mutate v1 fields.

Use the v2 API for sender-key lifecycle and authenticated expiry:

- `security::encrypt_for_recipient_v2`
- `security::ProtocolV2Packet::to_bytes`
- `security::ProtocolV2Packet::from_bytes`
- `security::decrypt_for_recipient_v2`

The low-level v1 API remains available for compatibility. It has no authenticated sender ID, key ID, or expiry.

## Envelope fields

All integer fields are unsigned-length or signed Unix-second values encoded big-endian.

| Field | Size |
|---|---:|
| Magic `QSV2` | 4 bytes |
| Version (`2`) | 1 byte |
| Created-at Unix seconds | 8 bytes |
| Expires-at Unix seconds | 8 bytes |
| Sender ID length | 2 bytes |
| Sender key ID length | 2 bytes |
| Inner v1 packet length | 8 bytes |
| Outer signature length | 2 bytes |
| Sender ID | variable, 1–128 bytes |
| Sender key ID | variable, 1–128 bytes |
| Complete serialized v1 packet | variable, bounded by v1 maximum |
| Outer ML-DSA-65 signature | fixed 3309 bytes |

The outer signature signs the canonical envelope header and payload, prefixed with the distinct domain `QUANTUMSHIELD-SIGNATURE-v2`. The inner v1 packet retains its own domain-separated ML-DSA signature and AES-GCM authentication.

## Time and key lifecycle rules

- `created_at` must be non-negative.
- `expires_at` must be later than `created_at`.
- Maximum envelope lifetime is 30 days.
- A receiver allows at most five minutes of future clock skew.
- A receiver rejects an envelope when `now >= expires_at`.
- Sender key validity is evaluated at the signed `created_at` timestamp.
- Active and retired keys may verify if the timestamp is within their registered validity interval.
- Revoked keys are always rejected, including for historical packets.
- Rotation requires a signature from the currently active key and binds sender ID, old/new key IDs, the new key fingerprint, and its validity interval.
- Emergency revocation of a compromised key must come from a separately authenticated administrative control plane.

The receiver must pin the initial sender ID/key ID/public-key binding through an authenticated out-of-band channel. Never trust a key merely because it appears in a packet.

## Replay protection

The SQLite replay store uses an immediate transaction and a uniqueness key containing:

- SHA-256 fingerprint of the trusted sender public key
- SHA-256 fingerprint of the recipient public key
- 128-bit message ID

Authentication/decryption and durable replay insertion are performed inside the same write transaction. Plaintext is returned only after the insert commits. Failed decryption rolls back and does not consume the message ID.

Replay records are not automatically expired. Protocol v1 has no authenticated expiry, and v2 replay retention must be coordinated with the protocol's signed expiry and a future, separately reviewed cleanup policy. Deleting records prematurely can re-enable replay. Unauthorized deletion or rollback of the SQLite replay database can also undo local replay history; production deployments must protect it with filesystem access controls and, where required, independently anchored backups/checkpoints.

## Key storage

ML-KEM-768 and ML-DSA-65 private material can be stored in the platform credential store through the `keyring` crate:

- Linux Secret Service
- Windows Credential Manager
- macOS Keychain

There is no plaintext-file fallback. Keyring access fails closed when the platform store is unavailable. Temporary serialized buffers are wrapped for zeroization on drop where supported. This does not prevent disclosure from a compromised process, memory dumps, or an unlocked user session.

## Trust database limitations

The SQLite trust registry persists pinned keys, validity windows, rotation state, and revocation state. Rotation statements are authenticated by the current signing key. However, a local SQLite database is not a hardware-backed monotonic log: an attacker able to roll back or replace the database can roll back trust state. Production deployments requiring rollback resistance must anchor registry versions or signed checkpoints in an independently protected control plane.

## Operational requirements

- Persist the replay database on durable storage and back it up with access controls.
- Do not share one database file over an unsupported network filesystem.
- Keep system clocks synchronized; clock rollback can affect expiry decisions.
- Protect the user's OS account and credential-store unlock state.
- Do not claim FIPS validation or production readiness from this implementation.
- Obtain an independent cryptographic audit before production use.
