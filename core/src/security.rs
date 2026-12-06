//! Security support for key lifecycle, trusted sender pinning, OS key storage,
//! and durable replay protection.
//!
//! OS keyrings protect secrets at rest. They do not protect a running process
//! from memory disclosure or an unlocked user session. There is deliberately
//! no plaintext-file fallback.

use std::path::Path;
use std::time::Duration;

use aws_lc_rs::digest::{digest, SHA256};
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::kem::{DecapsulationKey, ML_KEM_768};
use aws_lc_rs::signature::{PqdsaKeyPair, ML_DSA_65_SIGNING};
use keyring::Entry;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use zeroize::Zeroizing;

use crate::{
    build_packet_aad, decapsulate, decrypt, verify_signature, CryptoError, EncryptedMessage,
    EncryptedPacket, KeyPair, SigningIdentity, MESSAGE_ID_LEN,
};

const KEYRING_SERVICE: &str = "com.quantumshield.keys.v1";
const KEM_RECORD_MAGIC: &[u8; 4] = b"QSKM";
const KEM_RECORD_VERSION: u8 = 1;
const TRUST_ROTATION_DOMAIN: &[u8] = b"QUANTUMSHIELD-KEY-ROTATION-v1";
const TRUST_REVOCATION_DOMAIN: &[u8] = b"QUANTUMSHIELD-KEY-REVOCATION-v1";

fn storage_error<T>(_: T) -> CryptoError {
    CryptoError::KeyStorageFailed
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn keyring_entry(kind: &str, identity_id: &str) -> Result<Entry, CryptoError> {
    if !valid_identifier(identity_id) {
        return Err(CryptoError::InvalidInput);
    }

    let username = format!("{kind}:{identity_id}");
    Entry::new(KEYRING_SERVICE, &username).map_err(storage_error)
}

impl KeyPair {
    /// Store ML-KEM-768 private material in the native OS credential store.
    /// The public key is included so the pair can be restored consistently.
    pub fn store_in_os_keyring(&self, identity_id: &str) -> Result<(), CryptoError> {
        let private_key = self
            .decapsulation_key
            .key_bytes()
            .map_err(|_| CryptoError::KeyStorageFailed)?;

        let public_len = u16::try_from(self.public_key.len())
            .map_err(|_| CryptoError::KeyStorageFailed)?;
        let private_len = u16::try_from(private_key.as_ref().len())
            .map_err(|_| CryptoError::KeyStorageFailed)?;

        let mut record = Zeroizing::new(Vec::with_capacity(
            9 + self.public_key.len() + private_key.as_ref().len(),
        ));
        record.extend_from_slice(KEM_RECORD_MAGIC);
        record.push(KEM_RECORD_VERSION);
        record.extend_from_slice(&public_len.to_be_bytes());
        record.extend_from_slice(&private_len.to_be_bytes());
        record.extend_from_slice(&self.public_key);
        record.extend_from_slice(private_key.as_ref());

        keyring_entry("kem", identity_id)?
            .set_secret(record.as_slice())
            .map_err(storage_error)
    }

    /// Restore an ML-KEM-768 keypair from the native OS credential store.
    pub fn load_from_os_keyring(identity_id: &str) -> Result<Self, CryptoError> {
        let record = Zeroizing::new(
            keyring_entry("kem", identity_id)?
                .get_secret()
                .map_err(|_| CryptoError::KeyRestoreFailed)?,
        );

        if record.len() < 9
            || &record[0..4] != KEM_RECORD_MAGIC
            || record[4] != KEM_RECORD_VERSION
        {
            return Err(CryptoError::KeyRestoreFailed);
        }

        let public_len = u16::from_be_bytes([record[5], record[6]]) as usize;
        let private_len = u16::from_be_bytes([record[7], record[8]]) as usize;
        let expected_len = 9usize
            .checked_add(public_len)
            .and_then(|length| length.checked_add(private_len))
            .ok_or(CryptoError::KeyRestoreFailed)?;

        if record.len() != expected_len || public_len != 1184 || private_len == 0 {
            return Err(CryptoError::KeyRestoreFailed);
        }

        let public_end = 9 + public_len;
        let public_key = record[9..public_end].to_vec();
        let decapsulation_key = DecapsulationKey::new(&ML_KEM_768, &record[public_end..])
            .map_err(|_| CryptoError::KeyRestoreFailed)?;

        Ok(Self {
            decapsulation_key,
            public_key,
        })
    }

    /// Delete the stored ML-KEM key from the native OS credential store.
    pub fn delete_from_os_keyring(identity_id: &str) -> Result<(), CryptoError> {
        keyring_entry("kem", identity_id)?
            .delete_credential()
            .map_err(|_| CryptoError::KeyStorageFailed)
    }
}

impl SigningIdentity {
    /// Store an ML-DSA-65 private key as PKCS#8 in the native OS credential store.
    pub fn store_in_os_keyring(&self, identity_id: &str) -> Result<(), CryptoError> {
        let pkcs8 = self
            .private_key
            .to_pkcs8v1()
            .map_err(|_| CryptoError::KeyStorageFailed)?;
        let secret = Zeroizing::new(pkcs8.as_ref().to_vec());

        keyring_entry("mldsa", identity_id)?
            .set_secret(secret.as_slice())
            .map_err(storage_error)
    }

    /// Restore an ML-DSA-65 identity from the native OS credential store.
    pub fn load_from_os_keyring(identity_id: &str) -> Result<Self, CryptoError> {
        let secret = Zeroizing::new(
            keyring_entry("mldsa", identity_id)?
                .get_secret()
                .map_err(|_| CryptoError::KeyRestoreFailed)?,
        );
        let private_key = PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, secret.as_slice())
            .map_err(|_| CryptoError::KeyRestoreFailed)?;
        let public_key_der = private_key
            .public_key()
            .as_der()
            .map_err(|_| CryptoError::KeyRestoreFailed)?
            .as_ref()
            .to_vec();

        Ok(Self {
            private_key,
            public_key_der,
        })
    }

    /// Delete the stored ML-DSA key from the native OS credential store.
    pub fn delete_from_os_keyring(identity_id: &str) -> Result<(), CryptoError> {
        keyring_entry("mldsa", identity_id)?
            .delete_credential()
            .map_err(|_| CryptoError::KeyStorageFailed)
    }
}

fn open_sqlite(path: &Path) -> Result<Connection, CryptoError> {
    let connection =
        Connection::open(path).map_err(|_| CryptoError::PersistentStoreFailed)?;
    connection
        .busy_timeout(Duration::from_secs(5))
        .map_err(|_| CryptoError::PersistentStoreFailed)?;
    connection
        .execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=FULL;",
        )
        .map_err(|_| CryptoError::PersistentStoreFailed)?;
    Ok(connection)
}

/// Durable replay protection. Message IDs are namespaced by the SHA-256
/// fingerprint of the trusted sender key. Records are intentionally never
/// expired automatically: protocol v1 has no authenticated expiry timestamp.
pub struct PersistentReplayStore {
    connection: Connection,
}

impl PersistentReplayStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CryptoError> {
        let connection = open_sqlite(path.as_ref())?;
        Self::initialize(connection)
    }

    pub fn in_memory() -> Result<Self, CryptoError> {
        let connection =
            Connection::open_in_memory().map_err(|_| CryptoError::PersistentStoreFailed)?;
        Self::initialize(connection)
    }

    fn initialize(connection: Connection) -> Result<Self, CryptoError> {
        connection
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS replay_records (
                    sender_fingerprint BLOB NOT NULL,
                    recipient_fingerprint BLOB NOT NULL,
                    message_id BLOB NOT NULL,
                    accepted_at INTEGER NOT NULL DEFAULT (unixepoch()),
                    PRIMARY KEY (sender_fingerprint, recipient_fingerprint, message_id)
                 ) WITHOUT ROWID;",
            )
            .map_err(|_| CryptoError::PersistentStoreFailed)?;
        Ok(Self { connection })
    }

    /// Run the protected operation and durably record its message ID atomically.
    /// The IMMEDIATE transaction serializes competing writers. A failed
    /// operation is rolled back and does not consume the message ID.
    fn process_once<T>(
        &mut self,
        sender_fingerprint: &[u8],
        recipient_fingerprint: &[u8],
        message_id: &[u8; MESSAGE_ID_LEN],
        operation: impl FnOnce() -> Result<T, CryptoError>,
    ) -> Result<T, CryptoError> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| CryptoError::PersistentStoreFailed)?;

        let exists: i64 = transaction
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM replay_records
                    WHERE sender_fingerprint = ?1
                      AND recipient_fingerprint = ?2
                      AND message_id = ?3
                 )",
                params![
                    sender_fingerprint,
                    recipient_fingerprint,
                    message_id.as_slice()
                ],
                |row| row.get(0),
            )
            .map_err(|_| CryptoError::PersistentStoreFailed)?;

        if exists != 0 {
            return Err(CryptoError::ReplayDetected);
        }

        let result = operation()?;

        transaction
            .execute(
                "INSERT INTO replay_records
                 (sender_fingerprint, recipient_fingerprint, message_id)
                 VALUES (?1, ?2, ?3)",
                params![
                    sender_fingerprint,
                    recipient_fingerprint,
                    message_id.as_slice()
                ],
            )
            .map_err(|_| CryptoError::PersistentStoreFailed)?;

        transaction
            .commit()
            .map_err(|_| CryptoError::PersistentStoreFailed)?;

        Ok(result)
    }
}

/// Decrypt using persistent replay protection. The sender fingerprint is
/// derived from the explicitly trusted public key, not from packet metadata.
pub fn decrypt_for_recipient_persistent(
    recipient_keypair: &KeyPair,
    trusted_sender_public_key_der: &[u8],
    packet: &EncryptedPacket,
    associated_data: &[u8],
    replay_store: &mut PersistentReplayStore,
) -> Result<Vec<u8>, CryptoError> {
    crate::validate_inputs(0, associated_data.len())?;
    packet.validate_structure()?;

    let signature_message = packet.signature_message()?;
    verify_signature(
        trusted_sender_public_key_der,
        &signature_message,
        &packet.signature,
    )?;

    let sender_fingerprint = digest(&SHA256, trusted_sender_public_key_der);
    let sender_fingerprint = sender_fingerprint.as_ref();
    let recipient_fingerprint = digest(&SHA256, &recipient_keypair.public_key);
    let recipient_fingerprint = recipient_fingerprint.as_ref();

    replay_store.process_once(
        sender_fingerprint,
        recipient_fingerprint,
        &packet.message_id,
        || {
        let shared_secret = decapsulate(recipient_keypair, &packet.kem_ciphertext)?;
        let packet_aad = build_packet_aad(
            packet.version,
            &packet.message_id,
            &packet.kem_ciphertext,
            associated_data,
        );
        let encrypted = EncryptedMessage {
            salt: packet.salt,
            nonce: packet.nonce,
            ciphertext: packet.ciphertext.clone(),
        };
            decrypt(&shared_secret, &encrypted, &packet_aad)
        },
    )
}

/// Resolve a sender's pinned key and decrypt with durable replay protection.
/// The caller supplies sender/key IDs from its authenticated application context.
/// Protocol v1 does not carry these identifiers or an authenticated creation time.
pub fn decrypt_for_recipient_from_registry(
    recipient_keypair: &KeyPair,
    registry: &TrustedSenderRegistry,
    sender_id: &str,
    key_id: &str,
    key_validity_time: i64,
    allow_retired: bool,
    packet: &EncryptedPacket,
    associated_data: &[u8],
    replay_store: &mut PersistentReplayStore,
) -> Result<Vec<u8>, CryptoError> {
    let trusted_key =
        registry.resolve_key(sender_id, key_id, key_validity_time, allow_retired)?;
    decrypt_for_recipient_persistent(
        recipient_keypair,
        &trusted_key,
        packet,
        associated_data,
        replay_store,
    )
}

/// Status of a sender signing key in the local trust registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SenderKeyStatus {
    Active,
    Retired,
    Revoked,
}

impl SenderKeyStatus {
    fn as_i64(self) -> i64 {
        match self {
            Self::Active => 0,
            Self::Retired => 1,
            Self::Revoked => 2,
        }
    }
}

/// SQLite-backed pinset and key lifecycle registry.
///
/// Initial pins must be established through an authenticated out-of-band
/// channel. Rotation requires a signature by the currently active key.
/// Revocation can be signed by the active key or performed out-of-band by an
/// application administrator after authenticating that administrative action.
pub struct TrustedSenderRegistry {
    connection: Connection,
}

impl TrustedSenderRegistry {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CryptoError> {
        let connection = open_sqlite(path.as_ref())?;
        Self::initialize(connection)
    }

    pub fn in_memory() -> Result<Self, CryptoError> {
        let connection =
            Connection::open_in_memory().map_err(|_| CryptoError::PersistentStoreFailed)?;
        Self::initialize(connection)
    }

    fn initialize(connection: Connection) -> Result<Self, CryptoError> {
        connection
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS sender_keys (
                    sender_id TEXT NOT NULL,
                    key_id TEXT NOT NULL,
                    public_key_der BLOB NOT NULL,
                    fingerprint BLOB NOT NULL,
                    status INTEGER NOT NULL CHECK(status IN (0, 1, 2)),
                    not_before INTEGER NOT NULL,
                    not_after INTEGER NOT NULL,
                    PRIMARY KEY (sender_id, key_id)
                 ) WITHOUT ROWID;",
            )
            .map_err(|_| CryptoError::PersistentStoreFailed)?;
        Ok(Self { connection })
    }

    /// Pin the first sender key. This is a trust-on-first-use boundary and
    /// must only be called after authenticating the sender/key binding.
    pub fn pin_sender(
        &mut self,
        sender_id: &str,
        key_id: &str,
        public_key_der: &[u8],
        not_before: i64,
        not_after: i64,
    ) -> Result<(), CryptoError> {
        validate_sender_record(sender_id, key_id, public_key_der, not_before, not_after)?;
        let fingerprint = digest(&SHA256, public_key_der);

        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| CryptoError::PersistentStoreFailed)?;

        let count: i64 = transaction
            .query_row(
                "SELECT COUNT(*) FROM sender_keys WHERE sender_id = ?1",
                params![sender_id],
                |row| row.get(0),
            )
            .map_err(|_| CryptoError::PersistentStoreFailed)?;

        if count != 0 {
            return Err(CryptoError::KeyLifecycleFailed);
        }

        transaction
            .execute(
                "INSERT INTO sender_keys
                 (sender_id, key_id, public_key_der, fingerprint, status, not_before, not_after)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    sender_id,
                    key_id,
                    public_key_der,
                    fingerprint.as_ref(),
                    SenderKeyStatus::Active.as_i64(),
                    not_before,
                    not_after
                ],
            )
            .map_err(|_| CryptoError::PersistentStoreFailed)?;

        transaction
            .commit()
            .map_err(|_| CryptoError::PersistentStoreFailed)
    }

    /// Rotate an active key. The signed statement binds sender ID, old/new
    /// key IDs, new-key fingerprint, and validity interval.
    pub fn rotate_sender_key(
        &mut self,
        sender_id: &str,
        old_key_id: &str,
        new_key_id: &str,
        new_public_key_der: &[u8],
        not_before: i64,
        not_after: i64,
        old_key_signature: &[u8],
    ) -> Result<(), CryptoError> {
        validate_sender_record(
            sender_id,
            new_key_id,
            new_public_key_der,
            not_before,
            not_after,
        )?;
        if old_key_id == new_key_id || !valid_identifier(old_key_id) {
            return Err(CryptoError::InvalidInput);
        }

        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| CryptoError::PersistentStoreFailed)?;

        let old_public_key: Vec<u8> = transaction
            .query_row(
                "SELECT public_key_der FROM sender_keys
                 WHERE sender_id = ?1 AND key_id = ?2 AND status = 0",
                params![sender_id, old_key_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| CryptoError::PersistentStoreFailed)?
            .ok_or(CryptoError::SenderNotTrusted)?;

        let statement = rotation_statement(
            sender_id,
            old_key_id,
            new_key_id,
            new_public_key_der,
            not_before,
            not_after,
        )?;
        verify_signature(&old_public_key, &statement, old_key_signature)
            .map_err(|_| CryptoError::KeyLifecycleFailed)?;

        let fingerprint = digest(&SHA256, new_public_key_der);

        transaction
            .execute(
                "UPDATE sender_keys SET status = 1
                 WHERE sender_id = ?1 AND key_id = ?2 AND status = 0",
                params![sender_id, old_key_id],
            )
            .map_err(|_| CryptoError::PersistentStoreFailed)?;

        transaction
            .execute(
                "INSERT INTO sender_keys
                 (sender_id, key_id, public_key_der, fingerprint, status, not_before, not_after)
                 VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6)",
                params![
                    sender_id,
                    new_key_id,
                    new_public_key_der,
                    fingerprint.as_ref(),
                    not_before,
                    not_after
                ],
            )
            .map_err(|_| CryptoError::KeyLifecycleFailed)?;

        transaction
            .commit()
            .map_err(|_| CryptoError::PersistentStoreFailed)
    }

    /// Revoke a key after authenticating the revocation statement with the
    /// active signing key. If that key is compromised, use the separately
    /// authenticated administrative revocation path instead.
    pub fn revoke_sender_key(
        &mut self,
        sender_id: &str,
        key_id: &str,
        revocation_signature: &[u8],
    ) -> Result<(), CryptoError> {
        if !valid_identifier(sender_id) || !valid_identifier(key_id) {
            return Err(CryptoError::InvalidInput);
        }

        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| CryptoError::PersistentStoreFailed)?;

        let public_key: Vec<u8> = transaction
            .query_row(
                "SELECT public_key_der FROM sender_keys
                 WHERE sender_id = ?1 AND key_id = ?2 AND status = 0",
                params![sender_id, key_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| CryptoError::PersistentStoreFailed)?
            .ok_or(CryptoError::SenderNotTrusted)?;

        let statement = revocation_statement(sender_id, key_id);
        verify_signature(&public_key, &statement, revocation_signature)
            .map_err(|_| CryptoError::KeyLifecycleFailed)?;

        transaction
            .execute(
                "UPDATE sender_keys SET status = 2
                 WHERE sender_id = ?1 AND key_id = ?2 AND status IN (0, 1)",
                params![sender_id, key_id],
            )
            .map_err(|_| CryptoError::PersistentStoreFailed)?;

        transaction
            .commit()
            .map_err(|_| CryptoError::PersistentStoreFailed)
    }

    /// Administrative revocation. The caller MUST authenticate the
    /// administrator through a separate trusted control plane before calling.
    pub fn revoke_sender_key_out_of_band(
        &mut self,
        sender_id: &str,
        key_id: &str,
    ) -> Result<(), CryptoError> {
        if !valid_identifier(sender_id) || !valid_identifier(key_id) {
            return Err(CryptoError::InvalidInput);
        }

        let changed = self
            .connection
            .execute(
                "UPDATE sender_keys SET status = 2
                 WHERE sender_id = ?1 AND key_id = ?2 AND status IN (0, 1)",
                params![sender_id, key_id],
            )
            .map_err(|_| CryptoError::PersistentStoreFailed)?;

        if changed == 0 {
            return Err(CryptoError::SenderNotTrusted);
        }
        Ok(())
    }

    /// Resolve a pinned sender key. Retired keys are only returned when the
    /// caller explicitly requests historical verification.
    pub fn resolve_key(
        &self,
        sender_id: &str,
        key_id: &str,
        now: i64,
        allow_retired: bool,
    ) -> Result<Vec<u8>, CryptoError> {
        let (public_key, status, not_before, not_after): (Vec<u8>, i64, i64, i64) = self
            .connection
            .query_row(
                "SELECT public_key_der, status, not_before, not_after
                 FROM sender_keys WHERE sender_id = ?1 AND key_id = ?2",
                params![sender_id, key_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(|_| CryptoError::PersistentStoreFailed)?
            .ok_or(CryptoError::SenderNotTrusted)?;

        let allowed = status == SenderKeyStatus::Active.as_i64()
            || (allow_retired && status == SenderKeyStatus::Retired.as_i64());

        if !allowed || now < not_before || now > not_after {
            return Err(CryptoError::SenderNotTrusted);
        }

        Ok(public_key)
    }
}

fn validate_sender_record(
    sender_id: &str,
    key_id: &str,
    public_key_der: &[u8],
    not_before: i64,
    not_after: i64,
) -> Result<(), CryptoError> {
    if !valid_identifier(sender_id)
        || !valid_identifier(key_id)
        || public_key_der.is_empty()
        || public_key_der.len() > 4096
        || not_before >= not_after
    {
        return Err(CryptoError::InvalidInput);
    }
    Ok(())
}

fn append_identifier(output: &mut Vec<u8>, value: &str) -> Result<(), CryptoError> {
    let length = u16::try_from(value.len()).map_err(|_| CryptoError::InvalidInput)?;
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(value.as_bytes());
    Ok(())
}

fn rotation_statement(
    sender_id: &str,
    old_key_id: &str,
    new_key_id: &str,
    new_public_key_der: &[u8],
    not_before: i64,
    not_after: i64,
) -> Result<Vec<u8>, CryptoError> {
    let fingerprint = digest(&SHA256, new_public_key_der);
    let mut statement = Vec::new();
    statement.extend_from_slice(TRUST_ROTATION_DOMAIN);
    append_identifier(&mut statement, sender_id)?;
    append_identifier(&mut statement, old_key_id)?;
    append_identifier(&mut statement, new_key_id)?;
    statement.extend_from_slice(fingerprint.as_ref());
    statement.extend_from_slice(&not_before.to_be_bytes());
    statement.extend_from_slice(&not_after.to_be_bytes());
    Ok(statement)
}

fn revocation_statement(sender_id: &str, key_id: &str) -> Vec<u8> {
    let mut statement = Vec::new();
    statement.extend_from_slice(TRUST_REVOCATION_DOMAIN);
    // These identifiers are validated and bounded before this function is called.
    statement.extend_from_slice(&(sender_id.len() as u16).to_be_bytes());
    statement.extend_from_slice(sender_id.as_bytes());
    statement.extend_from_slice(&(key_id.len() as u16).to_be_bytes());
    statement.extend_from_slice(key_id.as_bytes());
    statement
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{encrypt_for_recipient, generate_keypair, SigningIdentity};

    #[test]
    fn persistent_replay_store_rejects_duplicate_and_keeps_failed_attempt_retryable() {
        let mut store = PersistentReplayStore::in_memory().unwrap();
        let fingerprint = [7u8; 32];
        let message_id = [9u8; MESSAGE_ID_LEN];

        let failed = store.process_once(&fingerprint, &[8u8; 32], &message_id, || {
            Err::<(), _>(CryptoError::DecryptionFailed)
        });
        assert_eq!(failed, Err(CryptoError::DecryptionFailed));

        let accepted = store.process_once(&fingerprint, &[8u8; 32], &message_id, || Ok(42));
        assert_eq!(accepted, Ok(42));

        let replay = store.process_once(&fingerprint, &[8u8; 32], &message_id, || Ok(43));
        assert_eq!(replay, Err(CryptoError::ReplayDetected));
    }

    #[test]
    fn persistent_replay_is_namespaced_by_sender_fingerprint() {
        let mut store = PersistentReplayStore::in_memory().unwrap();
        let message_id = [3u8; MESSAGE_ID_LEN];

        assert_eq!(store.process_once(&[1u8; 32], &[8u8; 32], &message_id, || Ok(1)), Ok(1));
        assert_eq!(store.process_once(&[2u8; 32], &[8u8; 32], &message_id, || Ok(2)), Ok(2));
    }

    #[test]
    fn trusted_sender_pin_and_revocation_work() {
        let sender = SigningIdentity::generate().unwrap();
        let mut registry = TrustedSenderRegistry::in_memory().unwrap();

        registry
            .pin_sender("alice", "key-1", sender.public_key_der(), 10, 100)
            .unwrap();

        assert_eq!(
            registry.resolve_key("alice", "key-1", 50, false).unwrap(),
            sender.public_key_der()
        );
        assert_eq!(
            registry.resolve_key("alice", "key-1", 101, false),
            Err(CryptoError::SenderNotTrusted)
        );

        let statement = revocation_statement("alice", "key-1");
        let signature = sender.sign(&statement).unwrap();
        registry
            .revoke_sender_key("alice", "key-1", &signature)
            .unwrap();

        assert_eq!(
            registry.resolve_key("alice", "key-1", 50, true),
            Err(CryptoError::SenderNotTrusted)
        );
    }

    #[test]
    fn trusted_sender_rotation_requires_old_key_signature() {
        let old_sender = SigningIdentity::generate().unwrap();
        let new_sender = SigningIdentity::generate().unwrap();
        let mut registry = TrustedSenderRegistry::in_memory().unwrap();

        registry
            .pin_sender("bob", "key-1", old_sender.public_key_der(), 1, 1000)
            .unwrap();

        let statement = rotation_statement(
            "bob",
            "key-1",
            "key-2",
            new_sender.public_key_der(),
            100,
            2000,
        )
        .unwrap();
        let signature = old_sender.sign(&statement).unwrap();

        registry
            .rotate_sender_key(
                "bob",
                "key-1",
                "key-2",
                new_sender.public_key_der(),
                100,
                2000,
                &signature,
            )
            .unwrap();

        assert_eq!(
            registry.resolve_key("bob", "key-1", 500, false),
            Err(CryptoError::SenderNotTrusted)
        );
        assert_eq!(
            registry.resolve_key("bob", "key-1", 500, true).unwrap(),
            old_sender.public_key_der()
        );
        assert_eq!(
            registry.resolve_key("bob", "key-2", 500, false).unwrap(),
            new_sender.public_key_der()
        );
    }

    #[test]
    fn persistent_decrypt_rejects_replay() {
        let receiver = generate_keypair().unwrap();
        let sender = SigningIdentity::generate().unwrap();
        let packet = encrypt_for_recipient(
            &receiver.public_key,
            &sender,
            b"persistent replay test",
            b"metadata",
        )
        .unwrap();
        let mut store = PersistentReplayStore::in_memory().unwrap();

        let first = decrypt_for_recipient_persistent(
            &receiver,
            sender.public_key_der(),
            &packet,
            b"metadata",
            &mut store,
        )
        .unwrap();
        assert_eq!(first, b"persistent replay test");

        assert_eq!(
            decrypt_for_recipient_persistent(
                &receiver,
                sender.public_key_der(),
                &packet,
                b"metadata",
                &mut store,
            ),
            Err(CryptoError::ReplayDetected)
        );
    }
}
