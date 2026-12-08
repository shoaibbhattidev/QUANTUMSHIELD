import os
import unittest
import uuid

from quantumshield import QuantumShield


@unittest.skipUnless(
    os.environ.get("QUANTUMSHIELD_RUN_KEYRING_TESTS") == "1",
    "requires an unlocked native OS credential store; set QUANTUMSHIELD_RUN_KEYRING_TESTS=1",
)
class NativeKeyringManualTests(unittest.TestCase):
    def test_kem_and_signing_keyring_roundtrips(self):
        identity_id = f"python-manual-{uuid.uuid4().hex}"
        signing_id = f"{identity_id}-sign"
        kem = QuantumShield.generate_keypair()
        signing = QuantumShield.generate_signing_identity()
        kem_stored = False
        signing_stored = False

        try:
            kem.store_in_os_keyring(identity_id)
            kem_stored = True
            restored_kem = type(kem).load_from_os_keyring(identity_id)
            self.assertEqual(kem.public_key, restored_kem.public_key)

            signing.store_in_os_keyring(signing_id)
            signing_stored = True
            restored_signing = type(signing).load_from_os_keyring(signing_id)
            self.assertEqual(signing.public_key_der, restored_signing.public_key_der)
        finally:
            if kem_stored:
                type(kem).delete_from_os_keyring(identity_id)
            if signing_stored:
                type(signing).delete_from_os_keyring(signing_id)


if __name__ == "__main__":
    unittest.main()
