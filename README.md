# QUANTUMSHIELD

<p align="center">
  <strong>Post-quantum cryptographic foundations for secure application messaging.</strong>
  <br />
  A Rust-first cryptographic engine built around modern post-quantum primitives, authenticated encryption, sender identity, and replay-aware message handling.
</p>

<p align="center">
  <a href="https://github.com/shoaibbhattidev/QUANTUMSHIELD/actions/workflows/ci.yml"><img src="https://github.com/shoaibbhattidev/QUANTUMSHIELD/actions/workflows/ci.yml/badge.svg" alt="Rust CI" /></a>
  <a href="https://github.com/shoaibbhattidev/QUANTUMSHIELD/actions/workflows/security-audit.yml"><img src="https://github.com/shoaibbhattidev/QUANTUMSHIELD/actions/workflows/security-audit.yml/badge.svg" alt="Security audit workflow" /></a>
  <a href="https://github.com/shoaibbhattidev/QUANTUMSHIELD/actions/workflows/platform-ci.yml"><img src="https://github.com/shoaibbhattidev/QUANTUMSHIELD/actions/workflows/platform-ci.yml/badge.svg" alt="Platform compatibility" /></a>
  <a href="https://github.com/shoaibbhattidev/QUANTUMSHIELD"><img src="https://img.shields.io/badge/language-Rust-orange?logo=rust" alt="Rust" /></a>
  <a href="https://github.com/shoaibbhattidev/QUANTUMSHIELD"><img src="https://img.shields.io/badge/status-research%20preview-orange" alt="Research preview" /></a>
</p>

<p align="center">
  <a href="#what-is-quantumshield">Overview</a> ·
  <a href="#cryptographic-design">Cryptographic design</a> ·
  <a href="#security-engine">Security engine</a> ·
  <a href="#getting-started">Getting started</a> ·
  <a href="#security-status">Security status</a>
</p>

---

> **Security status: Research preview — not production-ready.** The implementation has automated tests and security workflows, but independent cryptographic auditing and additional operational validation are still outstanding. Do not use it to protect production or safety-critical data.

## What is QUANTUMSHIELD?

QUANTUMSHIELD is an open-source, Rust-first cryptographic engine exploring how post-quantum key establishment can be combined with authenticated encryption, sender authentication, key lifecycle management, and durable replay protection.

The project is intentionally being developed from the cryptographic core outward. The Rust engine is the security-critical foundation; language bindings and higher-level services must not get ahead of its review and assurance work.

**The goal is not to make exaggerated promises.** QUANTUMSHIELD uses standardized post-quantum algorithm families, documents its trust assumptions, and makes remaining security gaps visible.

## At a glance

| Area | Current implementation |
| --- | --- |
| Key encapsulation | ML-KEM-768 |
| Digital signatures | ML-DSA-65 |
| Key derivation | HKDF-SHA256 |
| Authenticated encryption | AES-256-GCM |
| Message format | Canonical encrypted packet (v1) and signed envelope (v2) |
| Sender trust | SQLite-backed pinned sender identities and key lifecycle |
| Key storage | Native OS credential stores through the platform keyring |
| Replay protection | Bounded in-memory v1 cache and persistent SQLite v2 store |
| Core language | Rust (edition 2024) |
| Current assurance | Automated CI and bounded parser fuzz smoke tests; independent audit pending |

## Cryptographic design

QUANTUMSHIELD separates key establishment, key derivation, message encryption, and sender authentication into distinct stages.

| Component | Algorithm | Purpose |
| --- | --- | --- |
| Key encapsulation mechanism | **ML-KEM-768** | Establishes a shared secret between sender and recipient |
| Key derivation function | **HKDF-SHA256** | Derives key material from the shared secret |
| Authenticated encryption | **AES-256-GCM** | Protects message confidentiality and integrity |
| Digital signature | **ML-DSA-65** | Authenticates the sender and signed message data |

These are post-quantum-standardized algorithm families for key establishment and signatures, alongside a conventional symmetric authenticated-encryption construction. This does **not** mean the complete application has been proven quantum-safe, formally verified, or certified.

### Message protection flow

1. The sender encapsulates a shared secret to the recipient's ML-KEM-768 public key.
2. HKDF-SHA256 derives encryption key material.
3. AES-256-GCM encrypts and authenticates the plaintext using the supplied application context.
4. ML-DSA-65 signs the canonical packet data using a domain-separated signature message.
5. The recipient verifies the sender signature, decapsulates the shared secret, derives the key, and authenticates/decrypts the message.
6. The v2 path additionally validates sender trust, key state, envelope time limits, and persistent replay state.

The application context is part of the cryptographic API contract. Applications should define stable, protocol-specific context values and use the same value on encryption and decryption.

## Security engine

### Protocol v1 — encrypted packet

The original packet format provides encrypted message transport with a domain-separated ML-DSA-65 signature. It remains available for compatibility.

The low-level v1 API does not include authenticated sender IDs, sender key IDs, or message expiry. Sender public keys must therefore be trusted by the application through an authenticated key-distribution process.

### Protocol v2 — signed envelope

Protocol v2 wraps a complete v1 packet in an outer signed envelope. It binds:

- Sender identity and sender key ID
- Creation and expiry timestamps
- The complete serialized inner packet

The envelope has a maximum lifetime of 30 days and permits up to five minutes of future clock skew. Sender key validity is evaluated at the signed creation time. Revoked keys are rejected.

See [Protocol v2 specification](docs/PROTOCOL_V2.md) for the wire format, validation rules, and operational requirements.

### Sender trust and key lifecycle

The SQLite-backed trusted sender registry supports:

- Explicit initial sender-key pinning
- Active, retired, and revoked key states
- Authenticated key rotation signed by the currently active key
- Normal revocation and a separate administrative path for emergency revocation

**Trust bootstrap matters:** never trust a public key simply because it arrives inside a message. The initial sender ID, key ID, and public-key binding must be authenticated out of band.

### Private-key storage

The Rust engine provides save, restore, and delete operations backed by native operating-system credential stores:

| Platform | Credential store |
| --- | --- |
| Linux | Secret Service |
| Windows | Windows Credential Manager |
| macOS | Keychain |

There is no plaintext-file fallback. If the platform credential store is unavailable, keyring operations fail rather than silently writing private keys to an ordinary file.

A keyring does not protect a key from a compromised process, memory disclosure, malware running as the unlocked user, or an already-compromised operating-system account.

### Persistent replay protection

The v2 decryption path can use a SQLite-backed replay store. Its uniqueness scope combines:

- Sender public-key fingerprint
- Recipient public-key fingerprint
- Message ID

Authentication, decryption, and replay insertion are coordinated in a database write transaction. Plaintext is returned only after the replay record commits. Failed decryption does not consume the message ID.

Replay records are not automatically deleted. Removing old records without a carefully reviewed retention design can make previously accepted messages replayable.

## Repository structure

```text
QUANTUMSHIELD/
├── core/
│   ├── src/
│   │   ├── lib.rs                 # Core cryptographic API and packet format
│   │   └── security.rs            # Trust, protocol v2, key lifecycle, replay store
│   ├── fuzz/
│   │   └── fuzz_targets/           # v1 and v2 parser fuzz targets
│   ├── Cargo.toml
│   └── Cargo.lock
├── bindings/
│   └── python/                    # Early Python binding
├── docs/
│   ├── ENGINE_SECURITY_REVIEW.md
│   └── PROTOCOL_V2.md
├── .github/workflows/             # CI, platform, fuzz and audit workflows
└── deny.toml
```

## Getting started

### Requirements

- A supported stable Rust toolchain (edition 2024)
- Cargo
- On Linux, the Secret Service build dependencies used by the keyring integration: `libdbus-1-dev` and `pkg-config`

Install the Linux build dependencies on Debian/Ubuntu:

```bash
sudo apt-get update
sudo apt-get install -y build-essential pkg-config libdbus-1-dev
```

On Arch Linux:

```bash
sudo pacman -S --needed base-devel pkgconf dbus
```

### Build the Rust engine

Clone the repository:

```bash
git clone https://github.com/shoaibbhattidev/QUANTUMSHIELD.git
cd QUANTUMSHIELD
```

Build and test the core crate:

```bash
cargo build --manifest-path core/Cargo.toml --locked
cargo test --manifest-path core/Cargo.toml --locked
```

Run the quality checks:

```bash
cargo fmt --manifest-path core/Cargo.toml -- --check
cargo clippy --manifest-path core/Cargo.toml --all-targets --locked -- -D warnings
```

The Rust library source and public API are in `core/src/`. The engine is under active security review; API stability and production suitability are not guaranteed.

## Python SDK (early preview)

The Python SDK in `bindings/python/` is a thin interface to the Rust core, not a separate cryptographic implementation. It exposes both the legacy v1 API and protocol-v2 envelope encryption/decryption, persistent SQLite sender trust and replay stores, sender-key pinning, signed rotation and revocation.

The v1 `ReplayCache` remains process-local for compatibility. New integrations should use the v2 API with persistent stores. Local SQLite databases are not rollback-resistant; the SDK does not claim to prevent database rollback or deletion. See the [Python SDK README](bindings/python/README.md) for setup, examples, and security boundaries.

## Verification and engineering practices

The repository includes automated workflows for:

- Rust formatting, Clippy, locked builds, and unit tests
- Linux, Windows, and macOS core test jobs
- RustSec advisory checks and cargo-deny dependency policy checks
- Bounded coverage-guided fuzz smoke tests for v1 and v2 packet parsers
- Python binding compatibility checks

These checks are useful evidence of engineering discipline, not proof that cryptographic software is secure. A short fuzz smoke run is not a sustained fuzzing campaign, and CI compilation does not replace testing against real, unlocked OS credential stores.

## Security status

The project tracks security work explicitly rather than presenting unfinished controls as guarantees.

| Area | Status |
| --- | --- |
| Core cryptographic primitives and packet flow | Implemented |
| Domain-separated signatures | Implemented |
| OS credential-store integration | Implemented; real unlocked-keyring runtime checks remain |
| Sender pinning, rotation, and revocation | Implemented; authenticated out-of-band bootstrap required |
| Protocol v2 signed envelope and expiry | Implemented; review required |
| Persistent replay protection | Implemented; local database rollback/deletion remains a threat |
| Parser fuzz targets | Implemented; bounded CI smoke only |
| Dependency audit workflows | Implemented |
| Independent cryptographic audit | **Pending** |
| Production readiness / FIPS validation | **Not established** |

Read the [Engine Security Review](docs/ENGINE_SECURITY_REVIEW.md) before evaluating the implementation for security-sensitive use.

### Known limitations and threat-model notes

- Initial sender trust must be established through an authenticated out-of-band channel.
- Local SQLite trust and replay databases are not inherently rollback-resistant. An attacker able to replace or restore an older database may roll back local state.
- System clock integrity matters for expiry and key-validity decisions.
- OS credential stores do not defend against a compromised host or unlocked user session.
- Sustained fuzzing, manual runtime checks on each operating system, and an independent cryptographic audit remain outstanding.
- The repository has not yet declared a top-level project license. Check the repository's licensing status before redistribution or reuse.

## Roadmap

The current priority is to finish assurance of the Rust engine before expanding higher-level functionality.

- [x] Core ML-KEM / HKDF / AES-GCM / ML-DSA message flow
- [x] Domain-separated packet signatures
- [x] Native OS credential-store APIs
- [x] Trusted sender registry and key lifecycle operations
- [x] Signed protocol v2 envelope
- [x] Persistent replay store
- [x] Parser fuzz targets and dependency audit workflows
- [ ] Complete cross-platform CI verification for the current hardening revision
- [ ] Manual unlocked-keyring runtime tests on Linux, Windows, and macOS
- [ ] Define and validate a rollback-resistant trust/replay state strategy for deployments that require it
- [ ] Sustained fuzzing campaign and maintained regression corpus
- [ ] Independent cryptographic audit and remediation review
- [ ] Reassess production readiness only after the above evidence exists

## Contributing

Security-sensitive changes require extra care:

1. Keep cryptographic and protocol changes small, reviewable, and documented.
2. Add tests for both expected behavior and failure cases.
3. Preserve canonical encoding and domain separation.
4. Do not weaken trust bootstrap, signature verification, expiry, or replay checks for convenience.
5. Run formatting, Clippy, build, and tests before opening a pull request.
6. For vulnerability reports, avoid publishing exploitable details in a public issue before maintainers have had a chance to respond.

## Security disclosures

Please do not use public issue comments to disclose exploitable vulnerabilities, private keys, or sensitive production data. A private security reporting channel has not yet been configured for this repository; until one is available, contact the repository owner privately before sharing sensitive details.

## License

No top-level repository license has been declared yet. Until a license is added, do not assume that the source is available for unrestricted reuse, modification, or redistribution.

---

<p align="center">
  <sub>Built with Rust. Designed with explicit trust boundaries. Security claims backed by evidence, not hype.</sub>
</p>
