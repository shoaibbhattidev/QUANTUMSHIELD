# QUANTUMSHIELD Python SDK

This package provides a Python interface to the QUANTUMSHIELD Rust cryptographic core.

## Development install

Requirements: a supported Rust toolchain, Python 3.10+, and Maturin.

```bash
cd bindings/python
python -m venv .venv
source .venv/bin/activate
python -m pip install maturin
maturin develop
python -m unittest discover -s tests -v
```

## Example

```python
from quantumshield import QuantumShield

receiver = QuantumShield.generate_keypair()
sender = QuantumShield.generate_signing_identity()
replay_cache = QuantumShield.create_replay_cache()

packet = QuantumShield.encrypt_for_recipient(
    receiver.public_key,
    sender,
    b"private message",
    b"application context",
)

plaintext = QuantumShield.decrypt_for_recipient(
    receiver,
    sender.public_key_der,
    packet,
    replay_cache,
    b"application context",
)
assert plaintext == b"private message"
```

## Security notes

- Private key objects remain owned by native Rust objects; this SDK does not expose private-key export.
- Public keys and serialized encrypted packets are represented as Python `bytes`.
- The replay cache in this initial SDK is in-memory and process-local. It does not provide cross-process or restart-persistent replay protection.
- The sender public key supplied to decryption must already be trusted through an authenticated key-distribution mechanism.
- This SDK is an early development preview, not production-ready software. It has not undergone an independent security audit.
