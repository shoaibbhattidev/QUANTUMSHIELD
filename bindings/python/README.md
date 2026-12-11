# QUANTUMSHIELD Python SDK

This package exposes the QUANTUMSHIELD Rust cryptographic engine to Python. Cryptographic operations remain implemented in Rust; the binding does not provide a separate Python crypto implementation.

## Development install

Requirements: a supported Rust toolchain, Python 3.10+, Maturin, and the native keyring build dependencies required by the Rust core.

```bash
cd bindings/python
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip maturin
maturin develop
python -m unittest discover -s tests -v
```

## Protocol v2: persistent trust and replay protection

New integrations should use protocol v2 with a persistent trusted-sender registry and persistent replay store. The registry pins sender identity/key-ID/public-key bindings; the replay store records accepted message IDs transactionally in SQLite.

```python
import time
from pathlib import Path
from quantumshield import QuantumShield

receiver = QuantumShield.generate_keypair()
sender = QuantumShield.generate_signing_identity()
now = int(time.time())
Path("./state").mkdir(parents=True, exist_ok=True)

# The initial pin is a trust bootstrap operation. Authenticate the sender ID,
# key ID and public-key binding out of band before pinning.
registry = QuantumShield.open_trusted_sender_registry("./state/trust.sqlite")
registry.pin_sender(
    "alice", "signing-1", sender.public_key_der, now - 60, now + 86400
)

envelope = QuantumShield.encrypt_for_recipient_v2(
    receiver.public_key,
    sender,
    "alice",
    "signing-1",
    now,
    now + 3600,
    b"private message",
    b"application context",
)

replay_store = QuantumShield.open_persistent_replay_store("./state/replay.sqlite")
plaintext = QuantumShield.decrypt_for_recipient_v2(
    receiver, registry, envelope, int(time.time()), replay_store,
    b"application context",
)
assert plaintext == b"private message"
```

The recipient must supply the current Unix time in seconds. Keep both database files on durable local storage, restrict filesystem permissions, and back them up carefully. The local SQLite databases are **not rollback-resistant**: restoring an older database can restore older trust/replay state. This SDK does not claim to prevent that attack.

## Native OS keyring

The SDK exposes the Rust key-storage operations without exporting private key bytes:

- `KeyPair.store_in_os_keyring(identity_id)`, `KeyPair.load_from_os_keyring(identity_id)`, and `KeyPair.delete_from_os_keyring(identity_id)`.
- `SigningIdentity.store_in_os_keyring(identity_id)`, `SigningIdentity.load_from_os_keyring(identity_id)`, and `SigningIdentity.delete_from_os_keyring(identity_id)`.

These operations use the platform credential store (Linux Secret Service, Windows Credential Manager, or macOS Keychain). They fail if the native store is unavailable; there is no plaintext-file fallback. The keyring does not protect a compromised process or an already-unlocked user session. Operations are serialized within one process; applications sharing an identity across multiple processes must coordinate writes/deletes themselves because the OS credential stores do not provide a transaction across multiple entries.

An opt-in manual SDK integration test is provided for an unlocked desktop credential store. After installing the SDK, run:

```bash
QUANTUMSHIELD_RUN_KEYRING_TESTS=1 python -m unittest discover -s tests -p 'test_keyring_manual.py' -v
```

The test creates unique temporary credentials and deletes them after a successful round-trip. CI skips it unless the environment variable is explicitly set.

## Sender key lifecycle

The binding exposes the Rust trust-registry operations:

- `pin_sender(...)`: initial pin after authenticated out-of-band verification.
- `SigningIdentity.sign_key_rotation(...)` and `TrustedSenderRegistry.rotate_sender_key(...)`: rotate using a signature from the currently trusted key.
- `SigningIdentity.sign_key_revocation(...)` and `TrustedSenderRegistry.revoke_sender_key(...)`: signed revocation.
- `TrustedSenderRegistry.revoke_sender_key_out_of_band(...)`: emergency administrative path. Authenticate the administrator through a separate trusted control plane before calling it; the method itself does not authenticate the caller.
- `TrustedSenderRegistry.resolve_key(...)`: resolve an active or explicitly allowed retired key at a given Unix timestamp.

## Protocol v1 compatibility

The original `encrypt_for_recipient` / `decrypt_for_recipient` API remains available. It uses a bounded in-memory `ReplayCache`, which is process-local and does not survive restarts. Use protocol v2 and `PersistentReplayStore` for durable replay protection.

## Security notes

- Private key objects remain owned by native Rust objects; the SDK does not expose private-key export.
- Public keys and serialized encrypted packets/envelopes are represented as Python `bytes`.
- Initial sender trust must be established out of band. Never trust a key solely because it appears in an envelope.
- Protocol v2 checks sender identity, key ID, signature, key validity and envelope expiry before decryption.
- Persistent replay insertion is coordinated with successful authentication/decryption in the Rust SQLite transaction.
- Local SQLite state is vulnerable to deletion or rollback by an attacker who can replace the database. Strong rollback resistance requires an independently trusted monotonic anchor/control plane and is not implemented here.
- This SDK is an early development preview, not production-ready software. It has not undergone an independent security audit.

