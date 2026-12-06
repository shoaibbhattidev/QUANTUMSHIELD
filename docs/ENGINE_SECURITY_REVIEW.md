# QUANTUMSHIELD Rust Engine Security Review

Review baseline: `main` after PR #1 (domain-separated signatures) and PR #2 (initial Python SDK).

## Scope and current status

This review covers the Rust cryptographic core. It does not certify the implementation, establish FIPS validation, or replace an independent cryptographic audit.

Implemented in the current core:
- ML-KEM-768 encapsulation/decapsulation
- HKDF-SHA256 key derivation
- AES-256-GCM authenticated encryption
- ML-DSA-65 sender signatures
- Canonical packet encoding and structural parsing
- Domain-separated packet signatures
- Signature verification before replay-cache lookup and KEM decapsulation
- Bounded, process-local replay cache (legacy v1 API)
- OS credential-store persistence/restore for ML-KEM-768 and ML-DSA-65 private keys
- SQLite-backed trusted sender pinset with authenticated rotation and revocation
- Protocol v2 signed sender/key identifiers and authenticated creation/expiry metadata
- SQLite durable replay protection scoped by sender and recipient key fingerprints

## Findings

### 1. Private-key lifecycle and storage — implemented, pending CI and platform verification

`KeyPair` and `SigningIdentity` keep private key fields private, which is good, but the core has no supported persistence/restore API and no OS credential-store adapter. A process restart therefore loses generated identities unless callers invent their own unsafe storage.

Required implementation:
- Define a narrow secret-store trait and a platform adapter using native OS credential stores (Linux Secret Service, Windows Credential Manager, macOS Keychain).
- Store versioned, algorithm-tagged key records; never store private material in ordinary config files or logs.
- Use AWS-LC's documented ML-KEM serialization/reconstruction APIs and ML-DSA PKCS#8 serialization/reconstruction APIs behind private Rust methods.
- Wipe temporary serialized secret buffers on drop where possible; document that OS keyrings protect data at rest, not against a compromised process or unlocked user session.
- Fail closed when the OS credential store is unavailable. No plaintext-file fallback.

### 2. Sender identity trust — implemented as a pinning registry; deployment bootstrap remains operational

The decrypt API accepts a public-key byte slice named `trusted_sender_public_key_der`. It verifies the signature correctly, but the caller is responsible for proving that the supplied key belongs to the claimed sender. There is no built-in trust directory, identity binding, or revocation lookup.

Required implementation:
- Add an explicit trusted-sender registry abstraction.
- Bind a stable sender identifier to a key fingerprint and algorithm.
- Require trust to be established out-of-band (pinning, authenticated directory, or certificate validation); never auto-trust a key merely because it signed a packet.
- Preserve the low-level explicit-key API only as a clearly documented low-level primitive.

### 3. Key rotation and revocation — implemented in the v2 envelope/registry; rollback protection remains external

There are no key identifiers, lifecycle states, validity windows, rotation records, or revocation checks. A receiver cannot distinguish a current key from a retired or revoked one using the packet format.

Required protocol work:
- Specify a versioned key identifier and key epoch in a new packet protocol version before changing the wire format.
- Define active, retired, and revoked states; define whether retired keys may decrypt historical packets and whether revoked keys are rejected immediately.
- Define authenticated registry updates and rollback protection.
- Keep protocol v1 parsing/verification behavior stable; do not silently reinterpret v1 bytes.

### 4. Replay protection — durable v2 path implemented; legacy v1 API remains process-local

The current `ReplayCache` is in-memory and bounded. It is lost on restart, is not shared between processes, and evicts old message IDs when full. A sufficiently old packet can therefore become acceptable again after eviction or restart.

Required implementation:
- Add a persistent replay-store interface with an atomic uniqueness constraint.
- Namespace replay identifiers by trusted sender fingerprint (and recipient/key scope where appropriate).
- Only release plaintext after the durable insert/commit succeeds.
- Keep failed authentication/decryption from consuming an ID.
- Do not delete replay records without a protocol-defined packet expiry/retention rule. Protocol v1 has no authenticated creation/expiry timestamp, so automatic TTL cleanup is unsafe for v1.

### 5. Parser robustness — fuzz target and bounded CI job added; execution evidence pending

The parser checks magic, version, fixed lengths, maximum packet size, and exact total length. Existing unit tests cover several malformed inputs, but there is no coverage-guided fuzz target.

Required implementation:
- Add a cargo-fuzz target for `EncryptedPacket::from_bytes`.
- Add a bounded scheduled/manual CI fuzz job rather than running long fuzz campaigns on developer laptops.
- Seed the corpus with valid packets and boundary/malformed examples.
- Keep the parser allocation bounded by the existing maximum packet size.

### 6. Dependency and CI security auditing — cargo-audit and cargo-deny CI added; execution evidence pending

The Rust CI currently checks formatting, build, and unit tests. It does not run advisory or dependency-policy checks.

Required implementation:
- Add `cargo audit` against the RustSec advisory database.
- Add `cargo deny` policy for advisories, duplicate crates, and dependency sources. License enforcement is intentionally deferred because the repository has not declared its own project license; the owner must choose that before the project can assert a license policy.
- Run checks on pull requests and on a schedule.
- Treat findings as review items; do not automatically upgrade cryptographic dependencies without compatibility and regression testing.

### 7. External cryptographic audit — pending independent auditor; cannot be self-certified

An independent reviewer must examine protocol design, implementation, dependency configuration, key lifecycle, side channels, failure behavior, and test evidence. Passing CI or adding a self-review document is not an external audit.

Required exit evidence:
- A named independent security auditor or qualified audit team.
- A written scope and threat model.
- A report with findings and remediation verification.
- No unresolved critical/high findings before production claims.

## Implementation status and remaining assurance gates

The branch now contains OS-keyring save/restore APIs, a persistent SQLite trust registry, signed key rotation/revocation helpers, a protocol v2 envelope with sender/key IDs and expiry, durable atomic replay protection, a parser fuzz target, and dependency audit workflows. Cargo audit and cargo-deny advisory/source checks are wired into CI; license enforcement is not enabled until the repository owner selects a project license. These changes are not considered verified until the branch CI completes successfully and a reviewer checks the resulting diff. The trust database is not rollback-resistant by itself; production deployments need an independently protected trust-state checkpoint. OS keyring APIs require runtime testing on Linux Secret Service, Windows Credential Manager, and macOS Keychain.

## Protocol and implementation order

1. Freeze and document protocol v1 wire format and current security assumptions.
2. Implemented OS keyring storage/restore APIs; platform integration tests remain a release gate.
3. Implemented SQLite sender pinning, signed rotation, and revocation; authenticated bootstrap remains an operator responsibility.
4. Implemented a signed v2 envelope with sender/key IDs and authenticated expiry; protocol review remains required.
5. Implemented atomic durable replay storage; no automatic cleanup is provided.
6. Added parser fuzzing and cargo-audit/cargo-deny CI; successful workflow runs remain pending.
7. Run all Rust formatting, build, unit, integration, negative, and fuzz smoke tests.
8. Perform a final internal security review, then commission an independent external audit.

## Non-goals and safety notes

- Do not claim the system is unbreakable or fully quantum-proof.
- Do not claim production readiness or FIPS validation of the complete application.
- The Python SDK is an early preview and must not drive new platform work until the Rust engine gates are satisfied.
- No pull request should be merged without explicit repository-owner approval.
