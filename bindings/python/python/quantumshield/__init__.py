"""Public Python interface for the QUANTUMSHIELD native engine."""

from ._native import (
    KeyPair,
    PersistentReplayStore,
    ReplayCache,
    SigningIdentity,
    TrustedSenderRegistry,
    decrypt_for_recipient as _decrypt_for_recipient,
    decrypt_for_recipient_v2 as _decrypt_for_recipient_v2,
    encrypt_for_recipient as _encrypt_for_recipient,
    encrypt_for_recipient_v2 as _encrypt_for_recipient_v2,
)

__version__ = "0.2.0"


class QuantumShield:
    """Convenience facade over the Rust cryptographic engine.

    Private key material remains inside native Rust objects. Protocol-v1's
    in-memory ReplayCache remains available for compatibility. New integrations
    should use protocol-v2 and persistent SQLite stores.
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
    def open_persistent_replay_store(path: str) -> PersistentReplayStore:
        """Open a durable replay database at an application-controlled path."""
        return PersistentReplayStore.open(path)

    @staticmethod
    def open_trusted_sender_registry(path: str) -> TrustedSenderRegistry:
        """Open the persistent sender trust registry.

        Pin initial sender keys only after authenticating their identity and
        key binding through an out-of-band channel.
        """
        return TrustedSenderRegistry.open(path)

    @staticmethod
    def encrypt_for_recipient(
        recipient_public_key: bytes,
        sender_identity: SigningIdentity,
        plaintext: bytes,
        associated_data: bytes = b"",
    ) -> bytes:
        """Create a protocol-v1 packet (legacy compatibility API)."""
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
        """Decrypt a protocol-v1 packet with process-local replay protection."""
        return _decrypt_for_recipient(
            recipient_keypair,
            trusted_sender_public_key_der,
            packet,
            associated_data,
            replay_cache,
        )

    @staticmethod
    def encrypt_for_recipient_v2(
        recipient_public_key: bytes,
        sender_identity: SigningIdentity,
        sender_id: str,
        sender_key_id: str,
        created_at: int,
        expires_at: int,
        plaintext: bytes,
        associated_data: bytes = b"",
    ) -> bytes:
        """Create a signed protocol-v2 envelope.

        Timestamps are Unix seconds. The receiver must have independently
        pinned the sender_id/sender_key_id/public-key binding.
        """
        return _encrypt_for_recipient_v2(
            recipient_public_key,
            sender_identity,
            sender_id,
            sender_key_id,
            created_at,
            expires_at,
            plaintext,
            associated_data,
        )

    @staticmethod
    def decrypt_for_recipient_v2(
        recipient_keypair: KeyPair,
        trusted_sender_registry: TrustedSenderRegistry,
        envelope: bytes,
        now: int,
        persistent_replay_store: PersistentReplayStore,
        associated_data: bytes = b"",
    ) -> bytes:
        """Verify trust, signature and expiry, then decrypt once durably.

        The now argument must be the receiver's current Unix time in seconds.
        Keep both SQLite databases on durable storage with restrictive file
        permissions. Local SQLite files are not rollback-proof.
        """
        return _decrypt_for_recipient_v2(
            recipient_keypair,
            trusted_sender_registry,
            envelope,
            now,
            associated_data,
            persistent_replay_store,
        )


__all__ = [
    "KeyPair",
    "PersistentReplayStore",
    "QuantumShield",
    "ReplayCache",
    "SigningIdentity",
    "TrustedSenderRegistry",
    "__version__",
]
