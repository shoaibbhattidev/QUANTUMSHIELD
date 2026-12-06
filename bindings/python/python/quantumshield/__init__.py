"""Public Python interface for the QUANTUMSHIELD native engine."""

from ._native import (
    KeyPair,
    ReplayCache,
    SigningIdentity,
    decrypt_for_recipient as _decrypt_for_recipient,
    encrypt_for_recipient as _encrypt_for_recipient,
)

__version__ = "0.1.0"


class QuantumShield:
    """Convenience facade over the native Rust cryptographic engine.

    Key material remains inside native Rust objects. Public keys and serialized
    encrypted packets are exposed as Python bytes.
    """

    @staticmethod
    def generate_keypair() -> KeyPair:
        return KeyPair.generate()

    @staticmethod
    def generate_signing_identity() -> SigningIdentity:
        return SigningIdentity.generate()

    @staticmethod
    def create_replay_cache(capacity: int = 10_000) -> ReplayCache:
        return ReplayCache(capacity)

    @staticmethod
    def encrypt_for_recipient(
        recipient_public_key: bytes,
        sender_identity: SigningIdentity,
        plaintext: bytes,
        associated_data: bytes = b"",
    ) -> bytes:
        return _encrypt_for_recipient(
            recipient_public_key, sender_identity, plaintext, associated_data
        )

    @staticmethod
    def decrypt_for_recipient(
        recipient_keypair: KeyPair,
        trusted_sender_public_key_der: bytes,
        packet: bytes,
        replay_cache: ReplayCache,
        associated_data: bytes = b"",
    ) -> bytes:
        return _decrypt_for_recipient(
            recipient_keypair,
            trusted_sender_public_key_der,
            packet,
            associated_data,
            replay_cache,
        )


__all__ = [
    "KeyPair",
    "QuantumShield",
    "ReplayCache",
    "SigningIdentity",
    "__version__",
]
