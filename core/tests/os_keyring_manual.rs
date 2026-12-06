//! Manual integration test for an unlocked native OS credential store.
//!
//! This test is ignored by default because CI runners may not have an unlocked
//! Secret Service / Credential Manager / Keychain session.
//!
//! Run on a desktop with its credential store unlocked:
//! cargo test --manifest-path core/Cargo.toml --test os_keyring_manual -- --ignored --nocapture

use std::time::{SystemTime, UNIX_EPOCH};

use quantumshield_core::{generate_keypair, SigningIdentity};

#[test]
#[ignore = "requires an unlocked native OS credential store"]
fn native_os_keyring_roundtrip_for_kem_and_signing_keys() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock must be after Unix epoch")
        .as_nanos();
    let identity_id = format!("manual-{}-{nonce}", std::process::id());

    // ML-KEM-768: persist, restore, compare the public identity, then delete.
    let kem = generate_keypair().expect("generate ML-KEM keypair");
    kem.store_in_os_keyring(&identity_id)
        .expect("store ML-KEM keypair in native keyring");
    let restored_kem = quantumshield_core::KeyPair::load_from_os_keyring(&identity_id)
        .expect("restore ML-KEM keypair from native keyring");
    assert_eq!(kem.public_key, restored_kem.public_key);
    quantumshield_core::KeyPair::delete_from_os_keyring(&identity_id)
        .expect("delete ML-KEM keypair from native keyring");

    // ML-DSA-65: persist, restore, compare the public identity, then delete.
    let signing = SigningIdentity::generate().expect("generate ML-DSA signing identity");
    let signing_id = format!("{identity_id}-sign");
    signing
        .store_in_os_keyring(&signing_id)
        .expect("store ML-DSA identity in native keyring");
    let restored_signing = SigningIdentity::load_from_os_keyring(&signing_id)
        .expect("restore ML-DSA identity from native keyring");
    assert_eq!(
        signing.public_key_der(),
        restored_signing.public_key_der()
    );
    SigningIdentity::delete_from_os_keyring(&signing_id)
        .expect("delete ML-DSA identity from native keyring");
}
