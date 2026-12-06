# QUANTUMSHIELD Rust Engine Security Review

Review baseline: `main` after PR #1 (domain-separated signatures) and PR #2 (initial Python SDK).

## Scope

This review covers the Rust cryptographic core. It does not certify the implementation, establish FIPS validation, or replace an independent cryptographic audit.

## Implemented engine capabilities

- ML-KEM-768 encapsulation/decapsulation
- HKDF-SHA256 key derivation
- AES-256-GCM authenticated encryption
- ML-DSA-65 sender signatures
- Canonical v1 packet encoding and structural parsing
- Domain-separated v1 packet signatures
- Signature verification before replay-cache lookup and KEM decapsulation
- Native OS credential-store save/restore APIs for ML-KEM-768 and ML-DSA-65 private keys
- SQLite-backed trusted sender pinning, signed key rotation, and revocation
- Protocol v2 envelope binding sender ID, sender key ID, creation time, expiry, and the complete v1 packet
- SQLite durable replay protection scoped to sender and recipient public-key fingerprints
- Fuzz targets for both v1 packet parsing and v2 envelope parsing
- RustSec advisory and cargo-deny dependency policy workflows
- Linux, Windows, and macOS build/test workflow

## Security implementation notes

### 1. Private-key lifecycle and storage

`KeyPair` and `SigningIdentity` keep private fields private. The new save/restore methods use the platform credential store through `keyring`:

- Linux Secret Service
- Windows Credential Manager
- macOS Keychain

ML-KEM records are versioned and include both public and private material. Restore validates that the public/private pair matches by performing a KEM encapsulation/decapsulation check. ML-DSA private keys are stored/restored using PKCS#8. Temporary serialized copies use zeroizing buffers where supported. There is no plaintext-file fallback.

Remaining verification: actual credential-store runtime behavior must be tested on each target OS with an unlocked keyring. OS keyrings do not protect against a compromised process, memory disclosure, or an unlocked user session.

### 2. Sender identity trust

The persistent `TrustedSenderRegistry` binds a stable sender ID and key ID to a public key, fingerprint, status, and validity interval. Protocol v2 signs sender ID and key ID in the envelope, then resolves the corresponding pinned key before decrypting.

Initial pinning is deliberately an out-of-band trust bootstrap. A receiver must authenticate the sender/key binding before calling `pin_sender`; a public key must never be trusted merely because it appears in a packet. The low-level v1 API accepting an explicit trusted public key remains available for compatibility.

### 3. Key rotation and revocation

The registry supports active, retired, and revoked signing-key states. Rotation statements bind sender ID, old/new key IDs, the new public-key fingerprint, and the new validity interval, and must be signed by the currently active key. The old key becomes retired and the replacement becomes active. Protocol v2 signs key IDs and creation time; retired keys are only accepted when the packet creation time falls inside the key validity interval. Revoked keys are always rejected.

Normal revocation can be signed by the active key. If that key is compromised, the caller must authenticate an administrative action through a separate control plane before using the out-of-band revocation method.

The local SQLite registry is not rollback-resistant by itself. An attacker able to replace or roll back the database can roll back trust state. Production deployments needing rollback resistance must anchor registry versions or signed checkpoints in an independently protected control plane.

### 4. Replay protection

The legacy v1 `ReplayCache` remains bounded and process-local. New v2 decryption can use `PersistentReplayStore`, which stores message IDs under a uniqueness key containing sender fingerprint, recipient fingerprint, and message ID.

The store uses an immediate SQLite transaction. Signature verification happens before the transaction; KEM decapsulation, authenticated decryption, and replay insertion happen while the write transaction is held. Plaintext is returned only after the replay insert commits. Failed decryption rolls back and does not consume the message ID. Tests cover reopen persistence and competing connections.

Replay records are not automatically expired. Deleting records prematurely can re-enable replay. The trust/replay databases must be protected against unauthorized deletion or rollback.

### 5. Parser robustness

Coverage-guided fuzz targets exist for `EncryptedPacket::from_bytes` and `ProtocolV2Packet::from_bytes`. CI runs bounded fuzz sessions for both parsers, in addition to malformed-input unit tests. These short smoke sessions are not a substitute for sustained fuzzing or an independently maintained corpus.

### 6. Dependency and CI security auditing

CI includes:

- `cargo audit` against the RustSec advisory database
- `cargo deny check advisories bans sources`
- Locked dependency builds/tests
- Formatting and Clippy checks
- Linux, Windows, and macOS core test jobs

The SQLite dependency was upgraded to a patched release after the audit detected an advisory in an earlier transitive `libsqlite3-sys` version. The committed lockfile pins the patched dependency graph.

License enforcement is intentionally deferred because the repository has not declared its own project license. The owner must choose a project license before the repository can assert a license policy. Dependency advisory/source checks do not substitute for a license decision.

### 7. External cryptographic audit

<badge>Pending independent auditor</badge>

An independent reviewer must examine protocol design, implementation, dependency configuration, key lifecycle, side channels, failure behavior, and test evidence. Passing CI or adding a self-review document is not an external audit.

Exit evidence required:
- A qualified independent security auditor or audit team
- Written scope and threat model
- Written report with findings and remediation verification
- No unresolved critical/high findings before production claims

## Current assurance gates

The implementation is on `security/rust-engine-hardening` and Draft PR #3. Do not merge until all current CI jobs pass and the diff has been reviewed. Platform CI validates compilation and tests on Linux, Windows, and macOS, but does not exercise a real unlocked OS keyring on each platform.

The fuzz workflow is a bounded CI smoke test. Longer fuzz campaigns, manual OS-keyring runtime checks, database rollback-resistance design, and the independent external audit remain assurance work.

## Non-goals and safety notes

- Do not claim the system is unbreakable or fully quantum-proof.
- Do not claim production readiness or FIPS validation of the complete application.
- Keep Python SDK and server/platform development paused until Rust engine assurance gates are satisfied.
- No pull request should be merged without explicit repository-owner approval.
