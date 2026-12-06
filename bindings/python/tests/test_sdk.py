import unittest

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
            receiver,
            sender.public_key_der,
            packet,
            replay_cache,
            b"order:123",
        )

        self.assertEqual(plaintext, b"private order information")

    def test_replayed_packet_is_rejected(self):
        receiver = QuantumShield.generate_keypair()
        sender = QuantumShield.generate_signing_identity()
        replay_cache = QuantumShield.create_replay_cache()

        packet = QuantumShield.encrypt_for_recipient(
            receiver.public_key,
            sender,
            b"one-time message",
        )

        QuantumShield.decrypt_for_recipient(
            receiver, sender.public_key_der, packet, replay_cache
        )

        with self.assertRaises(RuntimeError):
            QuantumShield.decrypt_for_recipient(
                receiver, sender.public_key_der, packet, replay_cache
            )


if __name__ == "__main__":
    unittest.main()
