# QUANTUMSHIELD Rust Engine Security Review

Review baseline: Rust engine after PRs #3 and #4, plus the Python protocol-v2/persistent-store binding changes proposed in PR #7. The Python binding changes remain subject to CI and review.

Last updated: 2026-12-11.

> **Assurance status: research preview.** This document records implementation evidence and known limitations. It is not an independent cryptographic audit, formal verification, FIPS validation, or a production-readiness certification.

## Scope

This review covers the Rust cryptographic core and its supporting security controls. It does not certify the complete application, deployment environment, Python SDK, or any application built on top of the library.

## Implemented engine capabilities

- ML-KEM-768 encapsulation/decapsulation
- HKDF-SHA256 key derivation
- AES-256-GCM authenticated encryption
- ML-DSA-65 sender signatures
- Canonical v1 packet encoding and structural parsing
- Domain-separated v1 packet signatures
- Protocol v2 signed envelope binding sender ID, sender key ID, creation time, expiry, and the complete inner packet
- Signature verification and sender-key trust validation in the authenticated message path
- Native OS credential-store save/restore/delete APIs for ML-KEM-768 and ML-DSA-65 private keys, now also exposed through the Python binding
- SQLite-backed trusted sender pinning, signed key rotation, and revocation
- SQLite durable replay protection scoped to sender and recipient public-key fingerprints
- Zeroization of the temporary in-place AEAD decryption buffer
- Fuzz targets for v1 packet parsing and v2 envelope parsing
- RustSec dependency advisory and cargo-deny policy workflows
- Linux, Windows, and macOS core build/test workflow

## Security implementation notes

### 1. Cryptographic construction

The Rust core combines ML-KEM-768 for key establishment, HKDF-SHA256 for key derivation, AES-256-GCM for authenticated encryption, and ML-DSA-65 for signatures.

These algorithm choices do not by themselves prove that the overall protocol or application is secure. Correctness also depends on encoding, nonce handling, key lifecycle, trust bootstrap, error handling, dependency behavior, and deployment assumptions. The project has not undergone an independent cryptographic audit.

### 2. Private-key lifecycle and OS credential storage

`KeyPair` and `SigningIdentity` keep private fields private. Save/restore/delete operations use the platform credential store through the `keyring` integration:

- Linux Secret Service
- Windows Credential Manager
- macOS Keychain

ML-KEM records are versioned and include public and private material. Restore validates that the public/private pair matches by performing an encapsulation/decapsulation check. ML-DSA private keys are stored/restored using PKCS#8. There is no plaintext-file fallback.

**Runtime evidence and remaining work:**

- A manual native keyring round-trip test for both ML-KEM and ML-DSA keys has passed on the developer's Linux desktop with its Secret Service unlocked.
- The Rust manual keyring integration test remains ignored by default; the developer previously ran it successfully on Linux with Secret Service unlocked.
- PR #7's opt-in Python keyring round-trip test was explicitly executed and passed on hosted Windows and macOS runners. This verifies the CI runner's native credential-store integration, but does not replace a manual test on the developer's own Windows/macOS desktop sessions.
- Cross-platform Rust core CI runs on Linux, Windows, and macOS; those general tests alone do not prove that an interactive, unlocked native credential store works on each platform.

OS keyrings do not protect secrets from a compromised process, memory disclosure, malware running as the unlocked user, or a compromised operating-system account.

### 3. Sender identity trust

The persistent `TrustedSenderRegistry` binds a stable sender ID and key ID to a public key, fingerprint, status, and validity interval. Protocol v2 signs sender identity and key ID in the envelope and resolves the corresponding pinned key before accepting the message.

Initial pinning is an out-of-band trust bootstrap. A receiver must authenticate the sender/key binding before calling `pin_sender`; a public key must never be trusted merely because it appears in a packet. The low-level v1 API accepting an explicit trusted public key remains available for compatibility.

### 4. Key rotation and revocation

The registry supports active, retired, and revoked signing-key states. Rotation statements bind sender ID, old/new key IDs, the new public-key fingerprint, and the new validity interval, and must be signed by the currently active key. The old key becomes retired and the replacement becomes active.

Protocol v2 signs key IDs and creation time. Retired keys are accepted only when the packet creation time falls inside the key validity interval. Revoked keys are rejected.

Normal revocation can be signed by the active key. If that key is compromised, the caller must authenticate an administrative action through a separate control plane before using the out-of-band emergency revocation method. Authorization of that separate control plane is an application/deployment responsibility.

The local SQLite registry is not rollback-resistant by itself. An attacker able to replace or roll back the database can roll back trust state. Deployments requiring rollback resistance need independently protected registry versions or signed checkpoints.

### 5. Replay protection

The legacy v1 `ReplayCache` remains bounded and process-local. The v2 path can use `PersistentReplayStore`, which stores message IDs under a uniqueness key containing sender fingerprint, recipient fingerprint, and message ID.

The persistent store uses an immediate SQLite transaction. Signature/trust validation is performed before plaintext is returned; KEM decapsulation, authenticated decryption, and replay insertion are coordinated with the write transaction. Plaintext is returned only after the replay record commits. Failed decryption rolls back and does not consume the message ID. Tests cover persistence across reopen and competing connections.

Replay records are not automatically expired. Deleting records prematurely can re-enable replay. The trust/replay databases must be protected against unauthorized deletion, replacement, and rollback. SQLite transactions do not themselves provide tamper evidence or rollback resistance.

### 6. Temporary plaintext-buffer zeroization

Merged PR #4 wraps the temporary in-place AEAD decryption buffer in `zeroize::Zeroizing`. This buffer contains plaintext after successful in-place decryption and is zeroized when the wrapper is dropped, including ordinary error exits.

The function preserves its existing API by returning an owned plaintext copy. **That returned plaintext allocation is caller-owned and is not automatically zeroized by this change.** Callers handling sensitive plaintext must define and implement an appropriate memory-lifecycle policy.

This change does not guarantee complete process-memory sanitization. Other copies, allocator behavior, compiler/runtime behavior, registers, swap, crash dumps, and application-level buffers are outside the guarantee of this local wrapper.

### 7. Parser robustness and fuzzing

Coverage-guided fuzz targets exist for the v1 packet parser and v2 envelope parser. The GitHub Actions fuzz workflow runs bounded smoke sessions for both targets, each limited to 120 seconds on pull requests/manual runs and 600 seconds on the weekly schedule, with a maximum input length of 1 MiB. Malformed-input unit tests provide additional coverage. These are still bounded campaigns, not continuous fuzzing.

These short CI runs are not a sustained fuzzing campaign, do not establish parser correctness, and are not a substitute for a maintained corpus and longer-running fuzz infrastructure.

### 8. Dependency checks and CI evidence

The repository has separate workflows for Rust CI, platform compatibility, RustSec/dependency checks, parser fuzz smoke tests, and Python SDK CI.

The Rust CI workflow runs formatting, Clippy with warnings denied, a locked build, and locked tests. The platform workflow runs locked Rust core tests on Linux, Windows, and macOS.

The security workflow runs:

- `cargo audit --file core/Cargo.lock`
- `cargo deny check advisories bans sources`

The repository's `deny.toml` contains a license allow-list, but the current workflow command does **not** invoke the `licenses` check. License-policy enforcement is therefore not currently established by that workflow. The repository also has not declared a top-level project license; the owner must decide and add one before making project licensing claims.

The committed lockfile and automated dependency checks are useful controls, but they do not prove that every dependency or integration is free of vulnerabilities.

### 9. Python SDK scope

The Python SDK remains an early preview, but the proposed PR #7 exposes the Rust protocol-v2 envelope API, persistent SQLite replay store, persistent trusted-sender registry, initial sender pinning, signed key rotation/revocation, emergency out-of-band revocation, and key resolution. The legacy v1 in-memory ReplayCache remains for compatibility.

PR #7 adds Python tests for v1 compatibility, v2 encrypt/decrypt, replay rejection after reopening the replay database, persisted sender trust, expiry rejection, signed key rotation, and signed revocation. It also exposes OS keyring save/restore/delete operations for both key types and adds an opt-in manual keyring test. The Python SDK CI builds and tests on Linux, Windows, and macOS, and its opt-in native keyring round-trip test was explicitly run on hosted Windows and macOS runners. The local developer desktop should still be tested on each target OS before relying on its credential-store setup. This does not establish feature parity for every Rust API, rollback resistance for local SQLite files, or production suitability. The SDK remains unaudited and must not be described as production-ready.

### 10. External cryptographic audit

**Pending independent auditor.**

An independent reviewer should examine protocol design, implementation, dependency configuration, key lifecycle, side channels, failure behavior, and test evidence. Passing CI or maintaining this self-review document is not an external audit.

Evidence expected before production claims:

- A qualified independent security auditor or audit team
- Written scope and threat model
- Written report with findings and remediation verification
- No unresolved critical/high findings before any production-readiness assessment

## Current verification record

The following evidence applies to the PR #4 head revision that was subsequently merged into `main`:

- Local `cargo fmt --manifest-path core/Cargo.toml -- --check`: passed.
- Local `cargo clippy --manifest-path core/Cargo.toml --all-targets -- -D warnings`: passed.
- Local `cargo test --manifest-path core/Cargo.toml`: 39 passed; 1 manual OS-keyring integration test ignored by default; 0 failed.
- GitHub Actions for PR #4: Rust CI, Rust Security Audit, Python SDK CI, Rust Platform Compatibility, and Parser Fuzz Smoke Test all completed successfully.
- PR #7 head `42c399fc99f8da6182c27f62c1d0cd68f0306ae3`: all 9 configured check runs completed successfully, including Rust formatting/build/tests, Linux/Windows/macOS core tests, Python SDK on Linux/Windows/macOS, dependency/advisory checks, and both parser fuzz targets. The opt-in Python keyring round-trip test explicitly passed on hosted Windows and macOS runners.
- PR #3 also merged after its required CI checks passed.

CI success is evidence that the configured checks passed for those revisions. It is not an audit or a guarantee of security.

## Open assurance work

1. Perform manual unlocked-keyring runtime round-trip tests on Windows and macOS; retain Linux test evidence.
2. Design a rollback/tamper-resistance strategy for trust and replay state if the deployment threat model requires it.
3. Run sustained fuzzing with a maintained regression corpus.
4. Decide and declare the repository's project license; then decide whether to enable cargo-deny license enforcement.
5. Complete review and merge of the Python protocol-v2/persistent trust and replay binding; verify the declared Python-version range and supported operating systems.
6. Obtain an independent cryptographic audit and verify remediation of findings.
7. Reassess production suitability only after the threat model and required assurance evidence are satisfied.

## Non-goals and safety notes

- Do not describe QUANTUMSHIELD as unbreakable or proven fully quantum-safe.
- Do not claim production readiness or FIPS validation of the complete application.
- Do not imply that OS keyrings protect against a compromised host or unlocked session.
- Do not imply that local SQLite state is rollback-resistant.
- Do not imply that local SQLite databases are rollback-resistant or that the Python SDK has undergone an independent audit.
- Keep higher-level application/platform expansion aligned with the assurance state of the Rust core.
