//! Security support for key lifecycle, trusted sender pinning, OS key storage,
//! and durable replay protection.
//!
//! OS keyrings protect secrets at rest. They do not protect a running process
//! from memory disclosure or an unlocked user session. There is deliberately
//! no plaintext-file fallback.

use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{KeyPair as SignatureKeyPairTrait, ML_DSA_65_SIGNING, PqdsaKeyPair};
use keyring::Entry;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use zeroize::Zeroizing;

use crate::{
    CryptoError, EncryptedMessage, EncryptedPacket, KeyPair, MESSAGE_ID_LEN, SigningIdentity,
    build_packet_aad, decapsulate, decrypt, verify_signature,
};

const KEYRING_SERVICE: &str = "com.quantumshield.keys.v1";
// Serializes keyring operations within this process. Applications that access
// the same identity from multiple processes must coordinate those processes.
static KEYRING_OPERATION_LOCK: Mutex<()> = Mutex::new(());

fn keyring_operation_guard() -> Result<MutexGuard<'static, ()>, CryptoError> {
    KEYRING_OPERATION_LOCK
        .lock()
        .map_err(|_| CryptoError::KeyStorageFailed)
}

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

const KEYRING_CHUNK_SIZE: usize = 2000;
const MAX_KEYRING_SECRET_LEN: usize = 64 * 1024;
const KEYRING_MANIFEST_MAGIC: &[u8; 4] = b"QSKR";
const KEYRING_MANIFEST_VERSION: u8 = 1;
const KEYRING_MANIFEST_LEN: usize = 4 + 1 + 16 + 2 + 4 + 32;

#[derive(Clone)]
struct KeyringManifest {
    generation: [u8; 16],
    chunk_count: usize,
    total_len: usize,
    digest: [u8; 32],
}

fn keyring_entry_for_username(username: &str) -> Result<Entry, CryptoError> {
    Entry::new(KEYRING_SERVICE, username).map_err(storage_error)
}

fn keyring_entry(kind: &str, identity_id: &str) -> Result<Entry, CryptoError> {
    if !valid_identifier(identity_id) {
        return Err(CryptoError::InvalidInput);
    }

    keyring_entry_for_username(&format!("{kind}:{identity_id}"))
}

fn keyring_manifest_entry(kind: &str, identity_id: &str) -> Result<Entry, CryptoError> {
    if !valid_identifier(identity_id) {
        return Err(CryptoError::InvalidInput);
    }

    keyring_entry_for_username(&format!("{kind}:{identity_id}:manifest"))
}

fn keyring_chunk_entry(
    kind: &str,
    identity_id: &str,
    generation: &[u8; 16],
    index: usize,
) -> Result<Entry, CryptoError> {
    if !valid_identifier(identity_id) {
        return Err(CryptoError::InvalidInput);
    }

    let generation_hex = generation
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    keyring_entry_for_username(&format!("{kind}:{identity_id}:{generation_hex}:{index}"))
}

fn encode_keyring_manifest(secret: &[u8], generation: [u8; 16]) -> Result<Vec<u8>, CryptoError> {
    if secret.is_empty() || secret.len() > MAX_KEYRING_SECRET_LEN {
        return Err(CryptoError::InvalidInput);
    }

    let chunk_count = secret.len().div_ceil(KEYRING_CHUNK_SIZE);
    let chunk_count = u16::try_from(chunk_count).map_err(|_| CryptoError::InvalidInput)?;
    let total_len = u32::try_from(secret.len()).map_err(|_| CryptoError::InvalidInput)?;
    let secret_digest = digest(&SHA256, secret);

    let mut manifest = Vec::with_capacity(KEYRING_MANIFEST_LEN);
    manifest.extend_from_slice(KEYRING_MANIFEST_MAGIC);
    manifest.push(KEYRING_MANIFEST_VERSION);
    manifest.extend_from_slice(&generation);
    manifest.extend_from_slice(&chunk_count.to_be_bytes());
    manifest.extend_from_slice(&total_len.to_be_bytes());
    manifest.extend_from_slice(secret_digest.as_ref());
    Ok(manifest)
}

fn decode_keyring_manifest(bytes: &[u8]) -> Result<KeyringManifest, CryptoError> {
    if bytes.len() != KEYRING_MANIFEST_LEN
        || &bytes[..4] != KEYRING_MANIFEST_MAGIC
        || bytes[4] != KEYRING_MANIFEST_VERSION
    {
        return Err(CryptoError::KeyRestoreFailed);
    }

    let mut generation = [0u8; 16];
    generation.copy_from_slice(&bytes[5..21]);

    let chunk_count = u16::from_be_bytes([bytes[21], bytes[22]]) as usize;
    let total_len = u32::from_be_bytes(
        bytes[23..27]
            .try_into()
            .map_err(|_| CryptoError::KeyRestoreFailed)?,
    ) as usize;

    if total_len == 0
        || total_len > MAX_KEYRING_SECRET_LEN
        || chunk_count != total_len.div_ceil(KEYRING_CHUNK_SIZE)
    {
        return Err(CryptoError::KeyRestoreFailed);
    }

    let mut secret_digest = [0u8; 32];
    secret_digest.copy_from_slice(&bytes[27..59]);

    Ok(KeyringManifest {
        generation,
        chunk_count,
        total_len,
        digest: secret_digest,
    })
}

fn read_keyring_manifest(
    kind: &str,
    identity_id: &str,
) -> Result<Option<KeyringManifest>, CryptoError> {
    let entry = keyring_manifest_entry(kind, identity_id)?;
    match entry.get_secret() {
        Ok(bytes) => decode_keyring_manifest(&bytes).map(Some),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(_) => Err(CryptoError::KeyRestoreFailed),
    }
}

fn cleanup_keyring_generation(
    kind: &str,
    identity_id: &str,
    generation: &[u8; 16],
    chunk_count: usize,
) {
    for index in 0..chunk_count {
        if let Ok(entry) = keyring_chunk_entry(kind, identity_id, generation, index) {
            let _ = entry.delete_credential();
        }
    }
}

/// Store a potentially large private-key record as bounded credential entries.
/// The manifest is written last. Operations are serialized within this process;
/// callers must also serialize access to the same identity across processes.
fn store_keyring_secret(kind: &str, identity_id: &str, secret: &[u8]) -> Result<(), CryptoError> {
    let _operation_guard = keyring_operation_guard()?;
    if !valid_identifier(identity_id) || secret.is_empty() || secret.len() > MAX_KEYRING_SECRET_LEN
    {
        return Err(CryptoError::InvalidInput);
    }

    let previous_manifest = read_keyring_manifest(kind, identity_id)?;
    let mut generation = [0u8; 16];
    SystemRandom::new()
        .fill(&mut generation)
        .map_err(|_| CryptoError::RandomGenerationFailed)?;

    let chunk_count = secret.len().div_ceil(KEYRING_CHUNK_SIZE);
    for (index, chunk) in secret.chunks(KEYRING_CHUNK_SIZE).enumerate() {
        let result = keyring_chunk_entry(kind, identity_id, &generation, index)
            .and_then(|entry| entry.set_secret(chunk).map_err(storage_error));
        if let Err(error) = result {
            cleanup_keyring_generation(kind, identity_id, &generation, chunk_count);
            return Err(error);
        }
    }

    let manifest = encode_keyring_manifest(secret, generation)?;
    if keyring_manifest_entry(kind, identity_id)?
        .set_secret(&manifest)
        .is_err()
    {
        cleanup_keyring_generation(kind, identity_id, &generation, chunk_count);
        return Err(CryptoError::KeyStorageFailed);
    }

    if let Some(previous) = previous_manifest {
        cleanup_keyring_generation(
            kind,
            identity_id,
            &previous.generation,
            previous.chunk_count,
        );
    }

    // Remove a legacy single-entry record after the new manifest is committed.
    if let Ok(legacy_entry) = keyring_entry(kind, identity_id) {
        let _ = legacy_entry.delete_credential();
    }

    Ok(())
}

/// Restore a chunked record, with a fallback for single-entry records written
/// by earlier QUANTUMSHIELD versions.
fn load_keyring_secret(kind: &str, identity_id: &str) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let _operation_guard = keyring_operation_guard()?;
    if let Some(manifest) = read_keyring_manifest(kind, identity_id)? {
        let mut secret = Zeroizing::new(Vec::with_capacity(manifest.total_len));

        for index in 0..manifest.chunk_count {
            let chunk = Zeroizing::new(
                keyring_chunk_entry(kind, identity_id, &manifest.generation, index)?
                    .get_secret()
                    .map_err(|_| CryptoError::KeyRestoreFailed)?,
            );
            let expected_len = (manifest.total_len - secret.len()).min(KEYRING_CHUNK_SIZE);
            if chunk.len() != expected_len {
                return Err(CryptoError::KeyRestoreFailed);
            }
            secret.extend_from_slice(chunk.as_slice());
        }

        let actual_digest = digest(&SHA256, secret.as_slice());
        if actual_digest.as_ref() != manifest.digest {
            return Err(CryptoError::KeyRestoreFailed);
        }

        return Ok(secret);
    }

    let legacy_secret = keyring_entry(kind, identity_id)?
        .get_secret()
        .map_err(|_| CryptoError::KeyRestoreFailed)?;
    Ok(Zeroizing::new(legacy_secret))
}

fn delete_keyring_secret(kind: &str, identity_id: &str) -> Result<(), CryptoError> {
    let _operation_guard = keyring_operation_guard()?;
    if let Some(manifest) = read_keyring_manifest(kind, identity_id)? {
        keyring_manifest_entry(kind, identity_id)?
            .delete_credential()
            .map_err(storage_error)?;
        cleanup_keyring_generation(
            kind,
            identity_id,
            &manifest.generation,
            manifest.chunk_count,
        );
        if let Ok(legacy_entry) = keyring_entry(kind, identity_id) {
            let _ = legacy_entry.delete_credential();
        }
        return Ok(());
    }

    keyring_entry(kind, identity_id)?
        .delete_credential()
        .map_err(storage_error)
}

fn encode_kem_keypair(keypair: &KeyPair) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let private_key = keypair
        .decapsulation_key
        .key_bytes()
        .map_err(|_| CryptoError::KeyStorageFailed)?;
    let public_len =
        u16::try_from(keypair.public_key.len()).map_err(|_| CryptoError::KeyStorageFailed)?;
    let private_len =
        u16::try_from(private_key.as_ref().len()).map_err(|_| CryptoError::KeyStorageFailed)?;

    let mut record = Zeroizing::new(Vec::with_capacity(
        9 + keypair.public_key.len() + private_key.as_ref().len(),
    ));
    record.extend_from_slice(KEM_RECORD_MAGIC);
    record.push(KEM_RECORD_VERSION);
    record.extend_from_slice(&public_len.to_be_bytes());
    record.extend_from_slice(&private_len.to_be_bytes());
    record.extend_from_slice(&keypair.public_key);
    record.extend_from_slice(private_key.as_ref());
    Ok(record)
}

fn decode_kem_keypair(record: &[u8]) -> Result<KeyPair, CryptoError> {
    if record.len() < 9 || &record[0..4] != KEM_RECORD_MAGIC || record[4] != KEM_RECORD_VERSION {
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

    // Restored decapsulation keys do not contain the public component.
    // Verify the separately stored public/private pair before accepting it.
    let encapsulation_key = EncapsulationKey::new(&ML_KEM_768, &public_key)
        .map_err(|_| CryptoError::KeyRestoreFailed)?;
    let (ciphertext, encapsulated_secret) = encapsulation_key
        .encapsulate()
        .map_err(|_| CryptoError::KeyRestoreFailed)?;
    let decapsulated_secret = decapsulation_key
        .decapsulate(Ciphertext::from(ciphertext.as_ref()))
        .map_err(|_| CryptoError::KeyRestoreFailed)?;
    if encapsulated_secret.as_ref() != decapsulated_secret.as_ref() {
        return Err(CryptoError::KeyRestoreFailed);
    }

    Ok(KeyPair {
        decapsulation_key,
        public_key,
    })
}

fn encode_signing_identity(identity: &SigningIdentity) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let pkcs8 = identity
        .private_key
        .to_pkcs8v1()
        .map_err(|_| CryptoError::KeyStorageFailed)?;
    Ok(Zeroizing::new(pkcs8.as_ref().to_vec()))
}

fn decode_signing_identity(secret: &[u8]) -> Result<SigningIdentity, CryptoError> {
    let private_key = PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, secret)
        .map_err(|_| CryptoError::KeyRestoreFailed)?;
    let public_key_der = private_key
        .public_key()
        .as_der()
        .map_err(|_| CryptoError::KeyRestoreFailed)?
        .as_ref()
        .to_vec();

    Ok(SigningIdentity {
        private_key,
        public_key_der,
    })
}

impl KeyPair {
    /// Store ML-KEM-768 private material in the native OS credential store.
    /// Large records are split into bounded entries for Windows Credential Manager.
    pub fn store_in_os_keyring(&self, identity_id: &str) -> Result<(), CryptoError> {
        let record = encode_kem_keypair(self)?;
        store_keyring_secret("kem", identity_id, record.as_slice())
    }

    /// Restore an ML-KEM-768 keypair from the native OS credential store.
    pub fn load_from_os_keyring(identity_id: &str) -> Result<Self, CryptoError> {
        let record = load_keyring_secret("kem", identity_id)?;
        decode_kem_keypair(record.as_slice())
    }

    /// Delete the stored ML-KEM key from the native OS credential store.
    pub fn delete_from_os_keyring(identity_id: &str) -> Result<(), CryptoError> {
        delete_keyring_secret("kem", identity_id)
    }
}

impl SigningIdentity {
    /// Store an ML-DSA-65 private key as PKCS#8 in the native OS credential store.
    /// Large records are split into bounded entries for Windows Credential Manager.
    pub fn store_in_os_keyring(&self, identity_id: &str) -> Result<(), CryptoError> {
        let secret = encode_signing_identity(self)?;
        store_keyring_secret("mldsa", identity_id, secret.as_slice())
    }

    /// Restore an ML-DSA-65 identity from the native OS credential store.
    pub fn load_from_os_keyring(identity_id: &str) -> Result<Self, CryptoError> {
        let secret = load_keyring_secret("mldsa", identity_id)?;
        decode_signing_identity(secret.as_slice())
    }

    /// Delete the stored ML-DSA key from the native OS credential store.
    pub fn delete_from_os_keyring(identity_id: &str) -> Result<(), CryptoError> {
        delete_keyring_secret("mldsa", identity_id)
    }
}

impl SigningIdentity {
    /// Sign a key-rotation statement for the trusted sender registry.
    pub fn sign_key_rotation(
        &self,
        rotation: &SenderKeyRotation<'_>,
    ) -> Result<Vec<u8>, CryptoError> {
        validate_sender_record(
            rotation.sender_id,
            rotation.new_key_id,
            rotation.new_public_key_der,
            rotation.not_before,
            rotation.not_after,
        )?;
        if !valid_identifier(rotation.old_key_id) || rotation.old_key_id == rotation.new_key_id {
            return Err(CryptoError::InvalidInput);
        }
        let statement = rotation_statement(
            rotation.sender_id,
            rotation.old_key_id,
            rotation.new_key_id,
            rotation.new_public_key_der,
            rotation.not_before,
            rotation.not_after,
        )?;
        self.sign(&statement)
    }
    /// Sign a key-revocation statement. This is useful when the current
    /// signing key is still trusted; compromised-key revocation must use
    /// the separately authenticated administrative path.
    pub fn sign_key_revocation(
        &self,
        sender_id: &str,
        key_id: &str,
    ) -> Result<Vec<u8>, CryptoError> {
        if !valid_identifier(sender_id) || !valid_identifier(key_id) {
            return Err(CryptoError::InvalidInput);
        }
        self.sign(&revocation_statement(sender_id, key_id))
    }
}

fn is_sqlite_busy(error: &rusqlite::Error) -> bool {
    matches!(
        error,
        rusqlite::Error::SqliteFailure(code, _)
            if matches!(
                code.code,
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
            )
    )
}

/// Retry only transient SQLite lock contention during database initialization.
/// This is important when multiple processes/connections first open the same
/// database concurrently (notably while switching a new database to WAL mode).
fn execute_batch_with_busy_retry(connection: &Connection, sql: &str) -> rusqlite::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(10);

    loop {
        match connection.execute_batch(sql) {
            Ok(()) => return Ok(()),
            Err(error) if is_sqlite_busy(&error) && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error),
        }
    }
}

fn open_sqlite(path: &Path) -> Result<Connection, CryptoError> {
    let connection = Connection::open(path).map_err(|_| CryptoError::PersistentStoreFailed)?;
    connection
        .busy_timeout(Duration::from_secs(5))
        .map_err(|_| CryptoError::PersistentStoreFailed)?;

    execute_batch_with_busy_retry(&connection, "PRAGMA journal_mode=WAL;")
        .map_err(|_| CryptoError::PersistentStoreFailed)?;
    connection
        .execute_batch("PRAGMA synchronous=FULL;")
        .map_err(|_| CryptoError::PersistentStoreFailed)?;

    Ok(connection)
}

/// Durable replay protection. Message IDs are namespaced by the SHA-256
/// fingerprints of the trusted sender and recipient keys. Records are intentionally never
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
        execute_batch_with_busy_retry(
            &connection,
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

const V2_PACKET_MAGIC: &[u8; 4] = b"QSV2";
const V2_SIGNATURE_DOMAIN: &[u8] = b"QUANTUMSHIELD-SIGNATURE-v2";
const V2_HEADER_LEN: usize = 35;
const MAX_V2_LIFETIME_SECONDS: i64 = 30 * 24 * 60 * 60;
const MAX_CLOCK_SKEW_SECONDS: i64 = 5 * 60;
const MAX_V2_PACKET_SIZE: usize = crate::MAX_PACKET_SIZE + 4096;

/// Protocol v2 envelope. It keeps the v1 encrypted packet intact while
/// authenticating sender ID, key ID, creation time, and expiry in an outer
/// domain-separated ML-DSA signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolV2Packet {
    pub sender_id: String,
    pub sender_key_id: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub packet: EncryptedPacket,
    pub signature: Vec<u8>,
}

impl ProtocolV2Packet {
    fn validate_metadata(&self) -> Result<(), CryptoError> {
        if !valid_identifier(&self.sender_id)
            || !valid_identifier(&self.sender_key_id)
            || self.created_at < 0
            || self.expires_at <= self.created_at
            || self.expires_at - self.created_at > MAX_V2_LIFETIME_SECONDS
            || self.signature.len() != crate::ML_DSA_SIGNATURE_LEN
        {
            return Err(CryptoError::InvalidPacketFormat);
        }
        Ok(())
    }

    fn signing_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        self.validate_metadata()?;
        let sender_len =
            u16::try_from(self.sender_id.len()).map_err(|_| CryptoError::InvalidPacketFormat)?;
        let key_id_len = u16::try_from(self.sender_key_id.len())
            .map_err(|_| CryptoError::InvalidPacketFormat)?;
        let inner_packet = self.packet.to_bytes()?;
        let packet_len =
            u64::try_from(inner_packet.len()).map_err(|_| CryptoError::PacketTooLarge)?;
        let total_len = V2_HEADER_LEN
            .checked_add(self.sender_id.len())
            .and_then(|length| length.checked_add(self.sender_key_id.len()))
            .and_then(|length| length.checked_add(inner_packet.len()))
            .ok_or(CryptoError::PacketTooLarge)?;

        if total_len > MAX_V2_PACKET_SIZE {
            return Err(CryptoError::PacketTooLarge);
        }

        let mut output = Vec::with_capacity(total_len);
        output.extend_from_slice(V2_PACKET_MAGIC);
        output.push(2);
        output.extend_from_slice(&self.created_at.to_be_bytes());
        output.extend_from_slice(&self.expires_at.to_be_bytes());
        output.extend_from_slice(&sender_len.to_be_bytes());
        output.extend_from_slice(&key_id_len.to_be_bytes());
        output.extend_from_slice(&packet_len.to_be_bytes());
        output.extend_from_slice(&(self.signature.len() as u16).to_be_bytes());
        output.extend_from_slice(self.sender_id.as_bytes());
        output.extend_from_slice(self.sender_key_id.as_bytes());
        output.extend_from_slice(&inner_packet);
        Ok(output)
    }

    fn signature_message(&self) -> Result<Vec<u8>, CryptoError> {
        let canonical = self.signing_bytes()?;
        let mut message = Vec::with_capacity(V2_SIGNATURE_DOMAIN.len() + canonical.len());
        message.extend_from_slice(V2_SIGNATURE_DOMAIN);
        message.extend_from_slice(&canonical);
        Ok(message)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        let mut output = self.signing_bytes()?;
        output.extend_from_slice(&self.signature);
        if output.len() > MAX_V2_PACKET_SIZE {
            return Err(CryptoError::PacketTooLarge);
        }
        Ok(output)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() > MAX_V2_PACKET_SIZE {
            return Err(CryptoError::PacketTooLarge);
        }
        if bytes.len() < V2_HEADER_LEN || &bytes[0..4] != V2_PACKET_MAGIC || bytes[4] != 2 {
            return Err(CryptoError::InvalidPacketFormat);
        }

        let created_at = i64::from_be_bytes(
            bytes[5..13]
                .try_into()
                .map_err(|_| CryptoError::InvalidPacketFormat)?,
        );
        let expires_at = i64::from_be_bytes(
            bytes[13..21]
                .try_into()
                .map_err(|_| CryptoError::InvalidPacketFormat)?,
        );
        let sender_len = u16::from_be_bytes([bytes[21], bytes[22]]) as usize;
        let key_id_len = u16::from_be_bytes([bytes[23], bytes[24]]) as usize;
        let packet_len_u64 = u64::from_be_bytes(
            bytes[25..33]
                .try_into()
                .map_err(|_| CryptoError::InvalidPacketFormat)?,
        );
        let packet_len =
            usize::try_from(packet_len_u64).map_err(|_| CryptoError::PacketTooLarge)?;
        let signature_len = u16::from_be_bytes([bytes[33], bytes[34]]) as usize;

        if sender_len == 0
            || sender_len > 128
            || key_id_len == 0
            || key_id_len > 128
            || packet_len == 0
            || packet_len > crate::MAX_PACKET_SIZE
            || signature_len != crate::ML_DSA_SIGNATURE_LEN
        {
            return Err(CryptoError::InvalidPacketFormat);
        }

        let expected_len = V2_HEADER_LEN
            .checked_add(sender_len)
            .and_then(|length| length.checked_add(key_id_len))
            .and_then(|length| length.checked_add(packet_len))
            .and_then(|length| length.checked_add(signature_len))
            .ok_or(CryptoError::PacketTooLarge)?;
        if bytes.len() != expected_len {
            return Err(CryptoError::InvalidPacketFormat);
        }

        let sender_start = V2_HEADER_LEN;
        let sender_end = sender_start + sender_len;
        let key_end = sender_end + key_id_len;
        let packet_end = key_end + packet_len;
        let sender_id = std::str::from_utf8(&bytes[sender_start..sender_end])
            .map_err(|_| CryptoError::InvalidPacketFormat)?
            .to_owned();
        let sender_key_id = std::str::from_utf8(&bytes[sender_end..key_end])
            .map_err(|_| CryptoError::InvalidPacketFormat)?
            .to_owned();
        let packet = EncryptedPacket::from_bytes(&bytes[key_end..packet_end])?;

        let parsed = Self {
            sender_id,
            sender_key_id,
            created_at,
            expires_at,
            packet,
            signature: bytes[packet_end..].to_vec(),
        };
        parsed.validate_metadata()?;
        Ok(parsed)
    }
}

/// Authenticated metadata for a protocol v2 envelope.
#[derive(Debug, Clone, Copy)]
pub struct V2EnvelopeMetadata<'a> {
    pub sender_id: &'a str,
    pub sender_key_id: &'a str,
    pub created_at: i64,
    pub expires_at: i64,
}

/// Encrypt a message in the protocol v2 envelope. The caller must use a
/// sender/key ID already registered by the receiver through an authenticated
/// trust bootstrap process.
pub fn encrypt_for_recipient_v2(
    recipient_public_key: &[u8],
    sender_identity: &SigningIdentity,
    metadata: V2EnvelopeMetadata<'_>,
    plaintext: &[u8],
    associated_data: &[u8],
) -> Result<ProtocolV2Packet, CryptoError> {
    if !valid_identifier(metadata.sender_id)
        || !valid_identifier(metadata.sender_key_id)
        || metadata.created_at < 0
        || metadata.expires_at <= metadata.created_at
        || metadata.expires_at - metadata.created_at > MAX_V2_LIFETIME_SECONDS
    {
        return Err(CryptoError::InvalidInput);
    }

    let packet = crate::encrypt_for_recipient(
        recipient_public_key,
        sender_identity,
        plaintext,
        associated_data,
    )?;
    let mut envelope = ProtocolV2Packet {
        sender_id: metadata.sender_id.to_owned(),
        sender_key_id: metadata.sender_key_id.to_owned(),
        created_at: metadata.created_at,
        expires_at: metadata.expires_at,
        packet,
        signature: vec![0u8; crate::ML_DSA_SIGNATURE_LEN],
    };
    let message = envelope.signature_message()?;
    envelope.signature = sender_identity.sign(&message)?;
    Ok(envelope)
}

/// Verify the v2 sender/key binding and time window, then decrypt with the
/// durable replay store. Revoked keys are rejected even for historical packets.
pub fn decrypt_for_recipient_v2(
    recipient_keypair: &KeyPair,
    registry: &TrustedSenderRegistry,
    envelope: &ProtocolV2Packet,
    now: i64,
    associated_data: &[u8],
    replay_store: &mut PersistentReplayStore,
) -> Result<Vec<u8>, CryptoError> {
    envelope.validate_metadata()?;
    if now < 0
        || envelope.created_at > now.saturating_add(MAX_CLOCK_SKEW_SECONDS)
        || now >= envelope.expires_at
    {
        return Err(CryptoError::InvalidPacketFormat);
    }

    let trusted_key = registry.resolve_key(
        &envelope.sender_id,
        &envelope.sender_key_id,
        envelope.created_at,
        true,
    )?;
    let signature_message = envelope.signature_message()?;
    verify_signature(&trusted_key, &signature_message, &envelope.signature)
        .map_err(|_| CryptoError::SignatureVerificationFailed)?;

    decrypt_for_recipient_persistent(
        recipient_keypair,
        &trusted_key,
        &envelope.packet,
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

/// Authenticated signing-key rotation request.
#[derive(Debug, Clone, Copy)]
pub struct SenderKeyRotation<'a> {
    pub sender_id: &'a str,
    pub old_key_id: &'a str,
    pub new_key_id: &'a str,
    pub new_public_key_der: &'a [u8],
    pub not_before: i64,
    pub not_after: i64,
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
        rotation: &SenderKeyRotation<'_>,
        old_key_signature: &[u8],
    ) -> Result<(), CryptoError> {
        validate_sender_record(
            rotation.sender_id,
            rotation.new_key_id,
            rotation.new_public_key_der,
            rotation.not_before,
            rotation.not_after,
        )?;
        if rotation.old_key_id == rotation.new_key_id || !valid_identifier(rotation.old_key_id) {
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
                params![rotation.sender_id, rotation.old_key_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| CryptoError::PersistentStoreFailed)?
            .ok_or(CryptoError::SenderNotTrusted)?;

        let statement = rotation_statement(
            rotation.sender_id,
            rotation.old_key_id,
            rotation.new_key_id,
            rotation.new_public_key_der,
            rotation.not_before,
            rotation.not_after,
        )?;
        verify_signature(&old_public_key, &statement, old_key_signature)
            .map_err(|_| CryptoError::KeyLifecycleFailed)?;

        let fingerprint = digest(&SHA256, rotation.new_public_key_der);

        transaction
            .execute(
                "UPDATE sender_keys SET status = 1
                 WHERE sender_id = ?1 AND key_id = ?2 AND status = 0",
                params![rotation.sender_id, rotation.old_key_id],
            )
            .map_err(|_| CryptoError::PersistentStoreFailed)?;

        transaction
            .execute(
                "INSERT INTO sender_keys
                 (sender_id, key_id, public_key_der, fingerprint, status, not_before, not_after)
                 VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6)",
                params![
                    rotation.sender_id,
                    rotation.new_key_id,
                    rotation.new_public_key_der,
                    fingerprint.as_ref(),
                    rotation.not_before,
                    rotation.not_after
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
        if !valid_identifier(sender_id) || !valid_identifier(key_id) {
            return Err(CryptoError::InvalidInput);
        }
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
    use crate::{encrypt_for_recipient, generate_keypair};

    #[test]
    fn keyring_manifest_roundtrips_chunked_secret_metadata() {
        let secret = vec![0xA5; KEYRING_CHUNK_SIZE + 17];
        let generation = [0x42; 16];

        let encoded = encode_keyring_manifest(&secret, generation).unwrap();
        let decoded = decode_keyring_manifest(&encoded).unwrap();

        assert_eq!(decoded.generation, generation);
        assert_eq!(decoded.chunk_count, 2);
        assert_eq!(decoded.total_len, secret.len());
        assert_eq!(decoded.digest.as_slice(), digest(&SHA256, &secret).as_ref());
    }

    #[test]
    fn keyring_manifest_rejects_invalid_magic_and_chunk_count() {
        let secret = vec![0x5A; KEYRING_CHUNK_SIZE + 1];
        let mut encoded = encode_keyring_manifest(&secret, [0x24; 16]).unwrap();

        encoded[0] ^= 0xFF;
        assert!(matches!(
            decode_keyring_manifest(&encoded),
            Err(CryptoError::KeyRestoreFailed)
        ));

        encoded = encode_keyring_manifest(&secret, [0x24; 16]).unwrap();
        encoded[21] = 0;
        encoded[22] = 0;
        assert!(matches!(
            decode_keyring_manifest(&encoded),
            Err(CryptoError::KeyRestoreFailed)
        ));
    }

    #[test]
    fn ml_kem_key_material_serialization_roundtrip() {
        let original = generate_keypair().unwrap();
        let record = encode_kem_keypair(&original).unwrap();
        let restored = decode_kem_keypair(record.as_slice()).unwrap();

        let (ciphertext, sender_secret) = crate::encapsulate(&original.public_key).unwrap();
        let receiver_secret = crate::decapsulate(&restored, &ciphertext).unwrap();
        assert_eq!(sender_secret.as_ref(), receiver_secret.as_ref());
        assert_eq!(original.public_key, restored.public_key);
    }

    #[test]
    fn ml_kem_key_material_rejects_mismatched_public_key() {
        let original = generate_keypair().unwrap();
        let mut record = encode_kem_keypair(&original).unwrap();
        record[9] ^= 1;
        assert_eq!(
            decode_kem_keypair(record.as_slice()).err(),
            Some(CryptoError::KeyRestoreFailed)
        );
    }

    #[test]
    fn ml_dsa_pkcs8_serialization_roundtrip() {
        let original = SigningIdentity::generate().unwrap();
        let secret = encode_signing_identity(&original).unwrap();
        let restored = decode_signing_identity(secret.as_slice()).unwrap();

        assert_eq!(original.public_key_der(), restored.public_key_der());
        let message = b"key storage roundtrip";
        let signature = original.sign(message).unwrap();
        verify_signature(restored.public_key_der(), message, &signature).unwrap();
    }

    #[test]
    fn protocol_v2_roundtrip_binds_sender_key_and_expiry() {
        let receiver = generate_keypair().unwrap();
        let sender = SigningIdentity::generate().unwrap();
        let mut registry = TrustedSenderRegistry::in_memory().unwrap();
        registry
            .pin_sender("alice", "signing-1", sender.public_key_der(), 100, 200)
            .unwrap();

        let envelope = encrypt_for_recipient_v2(
            &receiver.public_key,
            &sender,
            V2EnvelopeMetadata {
                sender_id: "alice",
                sender_key_id: "signing-1",
                created_at: 110,
                expires_at: 150,
            },
            b"v2 authenticated envelope",
            b"metadata",
        )
        .unwrap();

        let bytes = envelope.to_bytes().unwrap();
        let parsed = ProtocolV2Packet::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, envelope);

        let mut replay_store = PersistentReplayStore::in_memory().unwrap();
        let plaintext = decrypt_for_recipient_v2(
            &receiver,
            &registry,
            &parsed,
            120,
            b"metadata",
            &mut replay_store,
        )
        .unwrap();
        assert_eq!(plaintext, b"v2 authenticated envelope");

        assert_eq!(
            decrypt_for_recipient_v2(
                &receiver,
                &registry,
                &parsed,
                150,
                b"metadata",
                &mut replay_store,
            ),
            Err(CryptoError::InvalidPacketFormat)
        );
    }

    #[test]
    fn protocol_v2_rejects_untrusted_sender_key_id() {
        let receiver = generate_keypair().unwrap();
        let sender = SigningIdentity::generate().unwrap();
        let attacker = SigningIdentity::generate().unwrap();
        let mut registry = TrustedSenderRegistry::in_memory().unwrap();
        registry
            .pin_sender("alice", "signing-1", attacker.public_key_der(), 100, 200)
            .unwrap();

        let envelope = encrypt_for_recipient_v2(
            &receiver.public_key,
            &sender,
            V2EnvelopeMetadata {
                sender_id: "alice",
                sender_key_id: "signing-1",
                created_at: 110,
                expires_at: 150,
            },
            b"must not decrypt",
            b"",
        )
        .unwrap();

        let mut replay_store = PersistentReplayStore::in_memory().unwrap();
        assert_eq!(
            decrypt_for_recipient_v2(&receiver, &registry, &envelope, 120, b"", &mut replay_store,),
            Err(CryptoError::SignatureVerificationFailed)
        );
    }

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
    fn persistent_replay_survives_store_reopen() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "quantumshield-replay-{}-{unique}.sqlite",
            std::process::id()
        ));
        let fingerprint = [4u8; 32];
        let recipient_fingerprint = [5u8; 32];
        let message_id = [6u8; MESSAGE_ID_LEN];

        {
            let mut store = PersistentReplayStore::open(&path).unwrap();
            assert_eq!(
                store.process_once(&fingerprint, &recipient_fingerprint, &message_id, || Ok(()),),
                Ok(())
            );
        }

        {
            let mut reopened = PersistentReplayStore::open(&path).unwrap();
            assert_eq!(
                reopened
                    .process_once(&fingerprint, &recipient_fingerprint, &message_id, || Ok(()),),
                Err(CryptoError::ReplayDetected)
            );
        }

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
    }

    #[test]
    fn persistent_replay_is_atomic_across_connections() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "quantumshield-replay-race-{}-{unique}.sqlite",
            std::process::id()
        ));
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let sender = [11u8; 32];
        let recipient = [12u8; 32];
        let message_id = [13u8; MESSAGE_ID_LEN];

        let handles: Vec<_> = (0..2)
            .map(|_| {
                let path = path.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    let mut store = PersistentReplayStore::open(path).unwrap();
                    barrier.wait();
                    store.process_once(&sender, &recipient, &message_id, || Ok(1))
                })
            })
            .collect();

        let results: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect();

        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| **result == Err(CryptoError::ReplayDetected))
                .count(),
            1
        );

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
    }

    #[test]
    fn persistent_replay_is_namespaced_by_sender_fingerprint() {
        let mut store = PersistentReplayStore::in_memory().unwrap();
        let message_id = [3u8; MESSAGE_ID_LEN];

        assert_eq!(
            store.process_once(&[1u8; 32], &[8u8; 32], &message_id, || Ok(1)),
            Ok(1)
        );
        assert_eq!(
            store.process_once(&[2u8; 32], &[8u8; 32], &message_id, || Ok(2)),
            Ok(2)
        );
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

        let signature = sender.sign_key_revocation("alice", "key-1").unwrap();
        registry
            .revoke_sender_key("alice", "key-1", &signature)
            .unwrap();

        assert_eq!(
            registry.resolve_key("alice", "key-1", 50, true),
            Err(CryptoError::SenderNotTrusted)
        );
    }

    #[test]
    fn trusted_sender_registry_survives_database_reopen() {
        let sender = SigningIdentity::generate().unwrap();
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "quantumshield-trust-{}-{unique}.sqlite",
            std::process::id()
        ));

        {
            let mut registry = TrustedSenderRegistry::open(&path).unwrap();
            registry
                .pin_sender(
                    "persisted-sender",
                    "key-1",
                    sender.public_key_der(),
                    10,
                    100,
                )
                .unwrap();
        }

        {
            let registry = TrustedSenderRegistry::open(&path).unwrap();
            assert_eq!(
                registry
                    .resolve_key("persisted-sender", "key-1", 50, false)
                    .unwrap(),
                sender.public_key_der()
            );
        }

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
    }

    #[test]
    fn invalid_rotation_signature_does_not_change_trust_state() {
        let original = SigningIdentity::generate().unwrap();
        let attacker = SigningIdentity::generate().unwrap();
        let replacement = SigningIdentity::generate().unwrap();
        let mut registry = TrustedSenderRegistry::in_memory().unwrap();
        registry
            .pin_sender("carol", "key-1", original.public_key_der(), 1, 1000)
            .unwrap();

        let rotation = SenderKeyRotation {
            sender_id: "carol",
            old_key_id: "key-1",
            new_key_id: "key-2",
            new_public_key_der: replacement.public_key_der(),
            not_before: 100,
            not_after: 2000,
        };
        let forged = attacker.sign_key_rotation(&rotation).unwrap();

        assert_eq!(
            registry.rotate_sender_key(&rotation, &forged),
            Err(CryptoError::KeyLifecycleFailed)
        );
        assert_eq!(
            registry.resolve_key("carol", "key-1", 50, false).unwrap(),
            original.public_key_der()
        );
        assert_eq!(
            registry.resolve_key("carol", "key-2", 150, false),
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

        let rotation = SenderKeyRotation {
            sender_id: "bob",
            old_key_id: "key-1",
            new_key_id: "key-2",
            new_public_key_der: new_sender.public_key_der(),
            not_before: 100,
            not_after: 2000,
        };
        let signature = old_sender.sign_key_rotation(&rotation).unwrap();

        registry.rotate_sender_key(&rotation, &signature).unwrap();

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
