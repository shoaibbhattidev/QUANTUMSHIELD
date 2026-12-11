import tempfile
import time
import unittest
from pathlib import Path

from quantumshield import QuantumShield


class QuantumShieldSdkTests(unittest.TestCase):
    def test_encrypt_decrypt_roundtrip(self):
        receiver = QuantumShield.generate_keypair()
        sender = QuantumShield.generate_signing_identity()
        replay_cache = QuantumShield.create_replay_cache()

        packet = QuantumShield.encrypt_for_recipient(
            receiver.public_key,
            sender,
            b"private order information",
            b"order:123",
        )

        plaintext = QuantumShield.decrypt_for_recipient(
            receiver, sender.public_key_der, packet, replay_cache, b"order:123"
        )

        self.assertEqual(plaintext, b"private order information")

    def test_replayed_v1_packet_is_rejected(self):
        receiver = QuantumShield.generate_keypair()
        sender = QuantumShield.generate_signing_identity()
        replay_cache = QuantumShield.create_replay_cache()
        packet = QuantumShield.encrypt_for_recipient(
            receiver.public_key, sender, b"one-time message"
        )

        QuantumShield.decrypt_for_recipient(
            receiver, sender.public_key_der, packet, replay_cache
        )
        with self.assertRaises(RuntimeError):
            QuantumShield.decrypt_for_recipient(
                receiver, sender.public_key_der, packet, replay_cache
            )

    def test_v2_persistent_replay_survives_store_reopen(self):
        receiver = QuantumShield.generate_keypair()
        sender = QuantumShield.generate_signing_identity()
        now = int(time.time())

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            trust_path = str(root / "trust.sqlite")
            replay_path = str(root / "replay.sqlite")
            registry = QuantumShield.open_trusted_sender_registry(trust_path)
            registry.pin_sender(
                "alice", "key-1", sender.public_key_der, now - 60, now + 3600
            )
            envelope = QuantumShield.encrypt_for_recipient_v2(
                receiver.public_key,
                sender,
                "alice",
                "key-1",
                now,
                now + 300,
                b"persistent private message",
                b"conversation:42",
            )

            # The receiver trust pin must survive closing and reopening its DB.
            del registry
            registry = QuantumShield.open_trusted_sender_registry(trust_path)
            replay_store = QuantumShield.open_persistent_replay_store(replay_path)
            plaintext = QuantumShield.decrypt_for_recipient_v2(
                receiver, registry, envelope, now, replay_store, b"conversation:42"
            )
            self.assertEqual(plaintext, b"persistent private message")

            del replay_store
            replay_store = QuantumShield.open_persistent_replay_store(replay_path)
            with self.assertRaises(RuntimeError):
                QuantumShield.decrypt_for_recipient_v2(
                    receiver, registry, envelope, now, replay_store, b"conversation:42"
                )
            del replay_store
            del registry

    def test_v2_rejects_expired_envelope(self):
        receiver = QuantumShield.generate_keypair()
        sender = QuantumShield.generate_signing_identity()
        now = int(time.time())

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            registry = QuantumShield.open_trusted_sender_registry(
                str(root / "trust.sqlite")
            )
            registry.pin_sender(
                "alice", "key-1", sender.public_key_der, now - 60, now + 3600
            )
            envelope = QuantumShield.encrypt_for_recipient_v2(
                receiver.public_key, sender, "alice", "key-1", now, now + 60, b"expired"
            )
            replay_store = QuantumShield.open_persistent_replay_store(
                str(root / "replay.sqlite")
            )
            with self.assertRaises(RuntimeError):
                QuantumShield.decrypt_for_recipient_v2(
                    receiver, registry, envelope, now + 60, replay_store
                )
            del replay_store
            del registry

    def test_sender_key_rotation_is_signed_by_old_key(self):
        first = QuantumShield.generate_signing_identity()
        second = QuantumShield.generate_signing_identity()
        now = int(time.time())

        with tempfile.TemporaryDirectory() as directory:
            registry = QuantumShield.open_trusted_sender_registry(
                str(Path(directory) / "trust.sqlite")
            )
            registry.pin_sender(
                "bob", "key-1", first.public_key_der, now - 60, now + 3600
            )
            signature = first.sign_key_rotation(
                "bob", "key-1", "key-2", second.public_key_der, now, now + 7200
            )
            registry.rotate_sender_key(
                "bob",
                "key-1",
                "key-2",
                second.public_key_der,
                now,
                now + 7200,
                signature,
            )
            self.assertEqual(
                registry.resolve_key("bob", "key-2", now + 1, False),
                second.public_key_der,
            )
            with self.assertRaises(RuntimeError):
                registry.resolve_key("bob", "key-1", now + 1, False)
            self.assertEqual(
                registry.resolve_key("bob", "key-1", now + 1, True),
                first.public_key_der,
            )
            del registry


    def test_signed_sender_key_revocation(self):
        sender = QuantumShield.generate_signing_identity()
        now = int(time.time())

        with tempfile.TemporaryDirectory() as directory:
            registry = QuantumShield.open_trusted_sender_registry(
                str(Path(directory) / "trust.sqlite")
            )
            registry.pin_sender(
                "carol", "key-1", sender.public_key_der, now - 60, now + 3600
            )
            signature = sender.sign_key_revocation("carol", "key-1")
            registry.revoke_sender_key("carol", "key-1", signature)
            with self.assertRaises(RuntimeError):
                registry.resolve_key("carol", "key-1", now, True)
            del registry


if __name__ == "__main__":
    unittest.main()
