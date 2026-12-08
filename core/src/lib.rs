use std::collections::{HashSet, VecDeque};

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::hkdf::{HKDF_SHA256, Salt};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768, SharedSecret};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{
    KeyPair as SignatureKeyPairTrait, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use zeroize::Zeroizing;

// =============================================================================
// QUANTUMSHIELD protocol v1 constants
// =============================================================================

pub const PROTOCOL_VERSION: u8 = 1;

pub mod security;

const PACKET_MAGIC: &[u8; 4] = b"QSHD";

const HKDF_SALT_LEN: usize = 32;
const AES_GCM_NONCE_LEN: usize = 12;
const AES_GCM_TAG_LEN: usize = 16;

const ML_KEM_PUBLIC_KEY_LEN: usize = 1184;
const ML_KEM_CIPHERTEXT_LEN: usize = 1088;

const ML_DSA_SIGNATURE_LEN: usize = 3309;
const MAX_TRUSTED_PUBLIC_KEY_LEN: usize = 4096;

const MESSAGE_ID_LEN: usize = 16;

// 4 magic + 1 version + 16 ID + 2 KEM length
// + 32 salt + 12 nonce + 8 payload length + 2 signature length.
const PACKET_HEADER_LEN: usize = 77;

pub const MAX_PLAINTEXT_LEN: usize = 16 * 1024 * 1024;
pub const MAX_ASSOCIATED_DATA_LEN: usize = 64 * 1024;

const MAX_CIPHERTEXT_LEN: usize = MAX_PLAINTEXT_LEN + AES_GCM_TAG_LEN;
const MAX_PACKET_SIZE: usize = MAX_PLAINTEXT_LEN + 8192;

const AES_KEY_INFO: &[u8] = b"QUANTUMSHIELD-v1-AES-256-GCM";
const PACKET_AAD_DOMAIN: &[u8] = b"QUANTUMSHIELD-PACKET-v1";
const SIGNATURE_DOMAIN: &[u8] = b"QUANTUMSHIELD-SIGNATURE-v1";

// =============================================================================
// Errors
// =============================================================================

#[derive(Debug, PartialEq, Eq)]
pub enum CryptoError {
    KeyGenerationFailed,
    PublicKeyExportFailed,
    InvalidPublicKey,
    EncapsulationFailed,
    DecapsulationFailed,

    RandomGenerationFailed,
    KeyDerivationFailed,

    EncryptionFailed,
    DecryptionFailed,

    SignatureKeyGenerationFailed,
    SignatureGenerationFailed,
    SignatureVerificationFailed,

    InvalidPacketFormat,
    UnsupportedVersion,
    PacketTooLarge,
    InvalidInput,

    InvalidReplayCacheCapacity,
    ReplayDetected,
    KeyStorageFailed,
    KeyRestoreFailed,
    PersistentStoreFailed,
    SenderNotTrusted,
    KeyLifecycleFailed,
}

// =============================================================================
// ML-KEM-768 key management
// =============================================================================

pub struct KeyPair {
    decapsulation_key: DecapsulationKey,
    pub public_key: Vec<u8>,
}

/// Generate a receiver's ML-KEM-768 keypair.
pub fn generate_keypair() -> Result<KeyPair, CryptoError> {
    let private_key =
        DecapsulationKey::generate(&ML_KEM_768).map_err(|_| CryptoError::KeyGenerationFailed)?;

    let public_key = private_key
        .encapsulation_key()
        .map_err(|_| CryptoError::PublicKeyExportFailed)?;

    let public_bytes = public_key
        .key_bytes()
        .map_err(|_| CryptoError::PublicKeyExportFailed)?;

    Ok(KeyPair {
        decapsulation_key: private_key,
        public_key: public_bytes.as_ref().to_vec(),
    })
}

/// Establish a shared secret using a receiver's public key.
pub fn encapsulate(public_key: &[u8]) -> Result<(Vec<u8>, SharedSecret), CryptoError> {
    if public_key.len() != ML_KEM_PUBLIC_KEY_LEN {
        return Err(CryptoError::InvalidPublicKey);
    }

    let key = EncapsulationKey::new(&ML_KEM_768, public_key)
        .map_err(|_| CryptoError::InvalidPublicKey)?;

    let (ciphertext, secret) = key
        .encapsulate()
        .map_err(|_| CryptoError::EncapsulationFailed)?;

    Ok((ciphertext.as_ref().to_vec(), secret))
}

/// Recover a shared secret using the receiver's private key.
pub fn decapsulate(keypair: &KeyPair, ciphertext: &[u8]) -> Result<SharedSecret, CryptoError> {
    if ciphertext.len() != ML_KEM_CIPHERTEXT_LEN {
        return Err(CryptoError::DecapsulationFailed);
    }

    keypair
        .decapsulation_key
        .decapsulate(Ciphertext::from(ciphertext))
        .map_err(|_| CryptoError::DecapsulationFailed)
}

// =============================================================================
// ML-DSA-65 sender identity
// =============================================================================

/// Sender signing identity.
///
/// The private signing key is intentionally private.
/// Only the public key DER is exposed.
pub struct SigningIdentity {
    private_key: PqdsaKeyPair,
    public_key_der: Vec<u8>,
}

impl SigningIdentity {
    /// Generate a new ML-DSA-65 signing identity.
    pub fn generate() -> Result<Self, CryptoError> {
        let private_key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)
            .map_err(|_| CryptoError::SignatureKeyGenerationFailed)?;

        let public_key_der = private_key
            .public_key()
            .as_der()
            .map_err(|_| CryptoError::PublicKeyExportFailed)?;

        Ok(Self {
            private_key,
            public_key_der: public_key_der.as_ref().to_vec(),
        })
    }

    /// Export the public identity key.
    ///
    /// Distribute this through a trusted channel.
    pub fn public_key_der(&self) -> &[u8] {
        &self.public_key_der
    }

    /// Sign a complete canonical packet.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut signature = vec![0u8; ML_DSA_SIGNATURE_LEN];

        let signature_len = self
            .private_key
            .sign(message, &mut signature)
            .map_err(|_| CryptoError::SignatureGenerationFailed)?;

        if signature_len != ML_DSA_SIGNATURE_LEN {
            return Err(CryptoError::SignatureGenerationFailed);
        }

        Ok(signature)
    }
}

/// Verify a signature against an independently trusted sender public key.
fn verify_signature(
    trusted_public_key_der: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    if trusted_public_key_der.is_empty()
        || trusted_public_key_der.len() > MAX_TRUSTED_PUBLIC_KEY_LEN
        || signature.len() != ML_DSA_SIGNATURE_LEN
    {
        return Err(CryptoError::SignatureVerificationFailed);
    }

    let public_key = UnparsedPublicKey::new(&ML_DSA_65, trusted_public_key_der);

    public_key
        .verify(message, signature)
        .map_err(|_| CryptoError::SignatureVerificationFailed)
}

// =============================================================================
// Encrypted packet
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedPacket {
    pub version: u8,
    pub message_id: [u8; MESSAGE_ID_LEN],
    pub kem_ciphertext: Vec<u8>,
    pub salt: [u8; HKDF_SALT_LEN],
    pub nonce: [u8; AES_GCM_NONCE_LEN],
    pub ciphertext: Vec<u8>,
    pub signature: Vec<u8>,
}

// =============================================================================
// Input validation
// =============================================================================

fn validate_inputs(plaintext_len: usize, associated_data_len: usize) -> Result<(), CryptoError> {
    if plaintext_len > MAX_PLAINTEXT_LEN || associated_data_len > MAX_ASSOCIATED_DATA_LEN {
        return Err(CryptoError::PacketTooLarge);
    }

    Ok(())
}

impl EncryptedPacket {
    fn validate_structure(&self) -> Result<(), CryptoError> {
        if self.version != PROTOCOL_VERSION {
            return Err(CryptoError::UnsupportedVersion);
        }

        if self.kem_ciphertext.len() != ML_KEM_CIPHERTEXT_LEN
            || self.ciphertext.len() < AES_GCM_TAG_LEN
            || self.ciphertext.len() > MAX_CIPHERTEXT_LEN
            || self.signature.len() != ML_DSA_SIGNATURE_LEN
        {
            return Err(CryptoError::InvalidPacketFormat);
        }

        Ok(())
    }

    /// Build canonical bytes that are covered by the ML-DSA signature.
    ///
    /// Signature bytes themselves are excluded.
    fn signing_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        self.validate_structure()?;

        let kem_len = u16::try_from(self.kem_ciphertext.len())
            .map_err(|_| CryptoError::InvalidPacketFormat)?;

        let payload_len =
            u64::try_from(self.ciphertext.len()).map_err(|_| CryptoError::InvalidPacketFormat)?;

        let signature_len =
            u16::try_from(self.signature.len()).map_err(|_| CryptoError::InvalidPacketFormat)?;

        let total_len = PACKET_HEADER_LEN
            .checked_add(self.kem_ciphertext.len())
            .and_then(|n| n.checked_add(self.ciphertext.len()))
            .ok_or(CryptoError::PacketTooLarge)?;

        if total_len > MAX_PACKET_SIZE {
            return Err(CryptoError::PacketTooLarge);
        }

        let mut output = Vec::with_capacity(total_len);

        output.extend_from_slice(PACKET_MAGIC);
        output.push(self.version);
        output.extend_from_slice(&self.message_id);
        output.extend_from_slice(&kem_len.to_be_bytes());
        output.extend_from_slice(&self.salt);
        output.extend_from_slice(&self.nonce);
        output.extend_from_slice(&payload_len.to_be_bytes());
        output.extend_from_slice(&signature_len.to_be_bytes());
        output.extend_from_slice(&self.kem_ciphertext);
        output.extend_from_slice(&self.ciphertext);

        Ok(output)
    }

    /// Build the domain-separated message covered by the ML-DSA signature.
    fn signature_message(&self) -> Result<Vec<u8>, CryptoError> {
        let canonical_bytes = self.signing_bytes()?;

        let mut message = Vec::with_capacity(SIGNATURE_DOMAIN.len() + canonical_bytes.len());

        message.extend_from_slice(SIGNATURE_DOMAIN);
        message.extend_from_slice(&canonical_bytes);

        Ok(message)
    }

    /// Serialize the signed packet.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        let mut output = self.signing_bytes()?;

        output.extend_from_slice(&self.signature);

        if output.len() > MAX_PACKET_SIZE {
            return Err(CryptoError::PacketTooLarge);
        }

        Ok(output)
    }

    /// Parse and structurally validate a binary packet.
    ///
    /// This does not authenticate the sender. Signature verification
    /// happens in `decrypt_for_recipient`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() > MAX_PACKET_SIZE {
            return Err(CryptoError::PacketTooLarge);
        }

        if bytes.len() < PACKET_HEADER_LEN {
            return Err(CryptoError::InvalidPacketFormat);
        }

        if &bytes[0..4] != PACKET_MAGIC {
            return Err(CryptoError::InvalidPacketFormat);
        }

        let version = bytes[4];

        if version != PROTOCOL_VERSION {
            return Err(CryptoError::UnsupportedVersion);
        }

        let mut message_id = [0u8; MESSAGE_ID_LEN];
        message_id.copy_from_slice(&bytes[5..21]);

        let kem_len = u16::from_be_bytes([bytes[21], bytes[22]]) as usize;

        if kem_len != ML_KEM_CIPHERTEXT_LEN {
            return Err(CryptoError::InvalidPacketFormat);
        }

        let mut salt = [0u8; HKDF_SALT_LEN];
        salt.copy_from_slice(&bytes[23..55]);

        let mut nonce = [0u8; AES_GCM_NONCE_LEN];
        nonce.copy_from_slice(&bytes[55..67]);

        let payload_len_u64 = u64::from_be_bytes(
            bytes[67..75]
                .try_into()
                .map_err(|_| CryptoError::InvalidPacketFormat)?,
        );

        let payload_len =
            usize::try_from(payload_len_u64).map_err(|_| CryptoError::InvalidPacketFormat)?;

        let signature_len = u16::from_be_bytes([bytes[75], bytes[76]]) as usize;

        if !(AES_GCM_TAG_LEN..=MAX_CIPHERTEXT_LEN).contains(&payload_len)
            || signature_len != ML_DSA_SIGNATURE_LEN
        {
            return Err(CryptoError::InvalidPacketFormat);
        }

        let expected_len = PACKET_HEADER_LEN
            .checked_add(kem_len)
            .and_then(|n| n.checked_add(payload_len))
            .and_then(|n| n.checked_add(signature_len))
            .ok_or(CryptoError::PacketTooLarge)?;

        if bytes.len() != expected_len {
            return Err(CryptoError::InvalidPacketFormat);
        }

        let kem_start = PACKET_HEADER_LEN;
        let kem_end = kem_start + kem_len;
        let payload_end = kem_end + payload_len;

        Ok(Self {
            version,
            message_id,
            kem_ciphertext: bytes[kem_start..kem_end].to_vec(),
            salt,
            nonce,
            ciphertext: bytes[kem_end..payload_end].to_vec(),
            signature: bytes[payload_end..].to_vec(),
        })
    }
}

// =============================================================================
// HKDF-SHA256
// =============================================================================

fn derive_aes_key(
    shared_secret: &SharedSecret,
    salt_bytes: &[u8; HKDF_SALT_LEN],
) -> Result<LessSafeKey, CryptoError> {
    let salt = Salt::new(HKDF_SHA256, salt_bytes);
    let pseudo_random_key = salt.extract(shared_secret.as_ref());

    let key_material = pseudo_random_key
        .expand(&[AES_KEY_INFO], &AES_256_GCM)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    Ok(LessSafeKey::new(UnboundKey::from(key_material)))
}

// =============================================================================
// Packet authenticated data
// =============================================================================

fn build_packet_aad(
    version: u8,
    message_id: &[u8; MESSAGE_ID_LEN],
    kem_ciphertext: &[u8],
    associated_data: &[u8],
) -> Vec<u8> {
    let mut aad = Vec::new();

    aad.extend_from_slice(PACKET_AAD_DOMAIN);
    aad.push(version);
    aad.extend_from_slice(message_id);

    aad.extend_from_slice(&(kem_ciphertext.len() as u64).to_be_bytes());
    aad.extend_from_slice(kem_ciphertext);

    aad.extend_from_slice(&(associated_data.len() as u64).to_be_bytes());
    aad.extend_from_slice(associated_data);

    aad
}

// =============================================================================
// AES-256-GCM
// =============================================================================

fn encrypt(
    shared_secret: &SharedSecret,
    plaintext: &[u8],
    associated_data: &[u8],
) -> Result<EncryptedMessage, CryptoError> {
    validate_inputs(plaintext.len(), associated_data.len())?;

    let rng = SystemRandom::new();

    let mut salt = [0u8; HKDF_SALT_LEN];
    let mut nonce_bytes = [0u8; AES_GCM_NONCE_LEN];

    rng.fill(&mut salt)
        .map_err(|_| CryptoError::RandomGenerationFailed)?;

    rng.fill(&mut nonce_bytes)
        .map_err(|_| CryptoError::RandomGenerationFailed)?;

    let key = derive_aes_key(shared_secret, &salt)?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let mut ciphertext = plaintext.to_vec();

    key.seal_in_place_append_tag(nonce, Aad::from(associated_data), &mut ciphertext)
        .map_err(|_| CryptoError::EncryptionFailed)?;

    Ok(EncryptedMessage {
        salt,
        nonce: nonce_bytes,
        ciphertext,
    })
}

fn decrypt(
    shared_secret: &SharedSecret,
    message: &EncryptedMessage,
    associated_data: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if message.ciphertext.len() < AES_GCM_TAG_LEN
        || message.ciphertext.len() > MAX_CIPHERTEXT_LEN
        || associated_data.len() > MAX_ASSOCIATED_DATA_LEN
    {
        return Err(CryptoError::DecryptionFailed);
    }

    let key = derive_aes_key(shared_secret, &message.salt)?;
    let nonce = Nonce::assume_unique_for_key(message.nonce);

    // The AEAD implementation decrypts in place, so this buffer contains
    // plaintext after successful authentication. Zeroize it on every exit path.
    let mut ciphertext = Zeroizing::new(message.ciphertext.clone());

    let plaintext = key
        .open_in_place(nonce, Aad::from(associated_data), &mut ciphertext)
        .map_err(|_| CryptoError::DecryptionFailed)?;

    // Return an owned plaintext copy to the caller; the temporary in-place
    // buffer is zeroized when the Zeroizing wrapper is dropped.
    Ok(plaintext.to_vec())
}

struct EncryptedMessage {
    salt: [u8; HKDF_SALT_LEN],
    nonce: [u8; AES_GCM_NONCE_LEN],
    ciphertext: Vec<u8>,
}

// =============================================================================
// Sender workflow
// =============================================================================

/// Encrypt and sign a message for a receiver.
///
/// The sender's signing identity is separate from the receiver's KEM key.
pub fn encrypt_for_recipient(
    recipient_public_key: &[u8],
    sender_identity: &SigningIdentity,
    plaintext: &[u8],
    associated_data: &[u8],
) -> Result<EncryptedPacket, CryptoError> {
    validate_inputs(plaintext.len(), associated_data.len())?;

    if recipient_public_key.len() != ML_KEM_PUBLIC_KEY_LEN {
        return Err(CryptoError::InvalidPublicKey);
    }

    let (kem_ciphertext, shared_secret) = encapsulate(recipient_public_key)?;

    let mut message_id = [0u8; MESSAGE_ID_LEN];

    SystemRandom::new()
        .fill(&mut message_id)
        .map_err(|_| CryptoError::RandomGenerationFailed)?;

    let version = PROTOCOL_VERSION;

    let packet_aad = build_packet_aad(version, &message_id, &kem_ciphertext, associated_data);

    let encrypted = encrypt(&shared_secret, plaintext, &packet_aad)?;

    let mut packet = EncryptedPacket {
        version,
        message_id,
        kem_ciphertext,
        salt: encrypted.salt,
        nonce: encrypted.nonce,
        ciphertext: encrypted.ciphertext,
        signature: Vec::new(),
    };

    // Insert the expected signature length while building canonical bytes.
    packet.signature = vec![0u8; ML_DSA_SIGNATURE_LEN];

    let signature_message = packet.signature_message()?;

    packet.signature.clear();

    packet.signature = sender_identity.sign(&signature_message)?;

    Ok(packet)
}

// =============================================================================
// Replay protection
// =============================================================================

/// Bounded in-memory replay cache.
///
/// It is process-local. Applications needing replay protection across
/// restarts or multiple servers must use shared persistent storage.
pub struct ReplayCache {
    capacity: usize,
    seen: HashSet<[u8; MESSAGE_ID_LEN]>,
    order: VecDeque<[u8; MESSAGE_ID_LEN]>,
}

impl ReplayCache {
    pub fn new(capacity: usize) -> Result<Self, CryptoError> {
        if capacity == 0 {
            return Err(CryptoError::InvalidReplayCacheCapacity);
        }

        Ok(Self {
            capacity,
            seen: HashSet::with_capacity(capacity),
            order: VecDeque::with_capacity(capacity),
        })
    }

    fn contains(&self, message_id: &[u8; MESSAGE_ID_LEN]) -> bool {
        self.seen.contains(message_id)
    }

    fn remember(&mut self, message_id: [u8; MESSAGE_ID_LEN]) {
        if self.seen.contains(&message_id) {
            return;
        }

        while self.seen.len() >= self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.seen.remove(&oldest);
            } else {
                break;
            }
        }

        self.seen.insert(message_id);
        self.order.push_back(message_id);
    }
}

// =============================================================================
// Receiver workflow
// =============================================================================

/// Verify sender identity, reject replays, then decrypt.
///
/// `trusted_sender_public_key_der` must come from a trusted identity
/// directory, pinned configuration, certificate system or other
/// authenticated key-distribution mechanism.
///
/// The message ID is recorded only after successful authentication
/// and decryption.
pub fn decrypt_for_recipient(
    recipient_keypair: &KeyPair,
    trusted_sender_public_key_der: &[u8],
    packet: &EncryptedPacket,
    associated_data: &[u8],
    replay_cache: &mut ReplayCache,
) -> Result<Vec<u8>, CryptoError> {
    validate_inputs(0, associated_data.len())?;

    packet.validate_structure()?;

    // Authenticate sender before replay-cache lookup and KEM decapsulation.
    let signature_message = packet.signature_message()?;

    verify_signature(
        trusted_sender_public_key_der,
        &signature_message,
        &packet.signature,
    )?;

    if replay_cache.contains(&packet.message_id) {
        return Err(CryptoError::ReplayDetected);
    }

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

    let plaintext = decrypt(&shared_secret, &encrypted, &packet_aad)?;

    // Only remember a message after successful verification and decryption.
    replay_cache.remember(packet.message_id);

    Ok(plaintext)
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn make_sender() -> SigningIdentity {
        SigningIdentity::generate().unwrap()
    }

    fn make_receiver() -> KeyPair {
        generate_keypair().unwrap()
    }

    fn make_packet(
        receiver: &KeyPair,
        sender: &SigningIdentity,
        plaintext: &[u8],
        aad: &[u8],
    ) -> EncryptedPacket {
        encrypt_for_recipient(&receiver.public_key, sender, plaintext, aad).unwrap()
    }

    #[test]
    fn ml_kem_shared_secret_matches() {
        let receiver = make_receiver();

        let (ciphertext, sender_secret) = encapsulate(&receiver.public_key).unwrap();

        let receiver_secret = decapsulate(&receiver, &ciphertext).unwrap();

        assert_eq!(sender_secret.as_ref(), receiver_secret.as_ref());
    }

    #[test]
    fn rejects_invalid_kem_public_key() {
        assert!(matches!(
            encapsulate(&[]),
            Err(CryptoError::InvalidPublicKey)
        ));
    }

    #[test]
    fn rejects_invalid_kem_ciphertext_length() {
        let receiver = make_receiver();

        assert!(matches!(
            decapsulate(&receiver, &[1u8]),
            Err(CryptoError::DecapsulationFailed)
        ));
    }

    #[test]
    fn signature_message_is_domain_separated() {
        let receiver = make_receiver();
        let sender = make_sender();
        let packet = make_packet(&receiver, &sender, b"domain test", b"metadata");

        let signing_bytes = packet.signing_bytes().unwrap();
        let signature_message = packet.signature_message().unwrap();

        assert!(signature_message.starts_with(SIGNATURE_DOMAIN));
        assert_eq!(
            &signature_message[SIGNATURE_DOMAIN.len()..],
            signing_bytes.as_slice()
        );
    }

    #[test]
    fn rejects_signature_without_domain_separation() {
        let receiver = make_receiver();
        let sender = make_sender();
        let packet = make_packet(&receiver, &sender, b"domain test", b"metadata");

        let signing_bytes = packet.signing_bytes().unwrap();
        let signature_message = packet.signature_message().unwrap();

        // The packet signature must verify over the domain-separated message.
        verify_signature(
            sender.public_key_der(),
            &signature_message,
            &packet.signature,
        )
        .unwrap();

        // The same signature must not verify over canonical packet bytes alone.
        assert!(matches!(
            verify_signature(sender.public_key_der(), &signing_bytes, &packet.signature,),
            Err(CryptoError::SignatureVerificationFailed)
        ));
    }

    #[test]
    fn ml_dsa_signature_verifies() {
        let sender = make_sender();

        let message = b"QUANTUMSHIELD signature test";
        let signature = sender.sign(message).unwrap();

        verify_signature(sender.public_key_der(), message, &signature).unwrap();
    }

    #[test]
    fn ml_dsa_rejects_modified_message() {
        let sender = make_sender();

        let signature = sender.sign(b"original").unwrap();

        assert!(matches!(
            verify_signature(sender.public_key_der(), b"modified", &signature,),
            Err(CryptoError::SignatureVerificationFailed)
        ));
    }

    #[test]
    fn ml_dsa_rejects_wrong_sender_key() {
        let sender = make_sender();
        let attacker = make_sender();

        let signature = sender.sign(b"message").unwrap();

        assert!(matches!(
            verify_signature(attacker.public_key_der(), b"message", &signature,),
            Err(CryptoError::SignatureVerificationFailed)
        ));
    }

    #[test]
    fn sender_receiver_complete_workflow() {
        let receiver = make_receiver();
        let sender = make_sender();

        let plaintext = b"Hello from QUANTUMSHIELD!";
        let aad = b"message-metadata";

        let packet = make_packet(&receiver, &sender, plaintext, aad);

        let mut replay_cache = ReplayCache::new(100).unwrap();

        let decrypted = decrypt_for_recipient(
            &receiver,
            sender.public_key_der(),
            &packet,
            aad,
            &mut replay_cache,
        )
        .unwrap();

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn serialized_packet_roundtrip() {
        let receiver = make_receiver();
        let sender = make_sender();

        let packet = make_packet(&receiver, &sender, b"serialized message", b"metadata");

        let bytes = packet.to_bytes().unwrap();
        let parsed = EncryptedPacket::from_bytes(&bytes).unwrap();

        assert_eq!(parsed, packet);

        let mut replay_cache = ReplayCache::new(100).unwrap();

        let decrypted = decrypt_for_recipient(
            &receiver,
            sender.public_key_der(),
            &parsed,
            b"metadata",
            &mut replay_cache,
        )
        .unwrap();

        assert_eq!(decrypted, b"serialized message");
    }

    #[test]
    fn rejects_modified_signature() {
        let receiver = make_receiver();
        let sender = make_sender();

        let mut packet = make_packet(&receiver, &sender, b"important message", b"metadata");

        packet.signature[0] ^= 1;

        let mut cache = ReplayCache::new(100).unwrap();

        assert!(matches!(
            decrypt_for_recipient(
                &receiver,
                sender.public_key_der(),
                &packet,
                b"metadata",
                &mut cache,
            ),
            Err(CryptoError::SignatureVerificationFailed)
        ));
    }

    #[test]
    fn rejects_modified_kem_ciphertext() {
        let receiver = make_receiver();
        let sender = make_sender();

        let mut packet = make_packet(&receiver, &sender, b"important message", b"metadata");

        packet.kem_ciphertext[0] ^= 1;

        let mut cache = ReplayCache::new(100).unwrap();

        assert!(matches!(
            decrypt_for_recipient(
                &receiver,
                sender.public_key_der(),
                &packet,
                b"metadata",
                &mut cache,
            ),
            Err(CryptoError::SignatureVerificationFailed)
        ));
    }

    #[test]
    fn rejects_modified_ciphertext() {
        let receiver = make_receiver();
        let sender = make_sender();

        let mut packet = make_packet(&receiver, &sender, b"important message", b"metadata");

        // The signature must also be invalidated when a signed field changes.
        packet.ciphertext[0] ^= 1;

        let mut cache = ReplayCache::new(100).unwrap();

        assert!(matches!(
            decrypt_for_recipient(
                &receiver,
                sender.public_key_der(),
                &packet,
                b"metadata",
                &mut cache,
            ),
            Err(CryptoError::SignatureVerificationFailed)
        ));
    }

    #[test]
    fn rejects_wrong_associated_data() {
        let receiver = make_receiver();
        let sender = make_sender();

        let packet = make_packet(
            &receiver,
            &sender,
            b"important message",
            b"correct-metadata",
        );

        let mut cache = ReplayCache::new(100).unwrap();

        assert!(matches!(
            decrypt_for_recipient(
                &receiver,
                sender.public_key_der(),
                &packet,
                b"wrong-metadata",
                &mut cache,
            ),
            Err(CryptoError::DecryptionFailed)
        ));
    }

    #[test]
    fn rejects_replayed_packet() {
        let receiver = make_receiver();
        let sender = make_sender();

        let packet = make_packet(&receiver, &sender, b"replay test", b"metadata");

        let mut cache = ReplayCache::new(100).unwrap();

        let first = decrypt_for_recipient(
            &receiver,
            sender.public_key_der(),
            &packet,
            b"metadata",
            &mut cache,
        );

        assert!(first.is_ok());

        assert!(matches!(
            decrypt_for_recipient(
                &receiver,
                sender.public_key_der(),
                &packet,
                b"metadata",
                &mut cache,
            ),
            Err(CryptoError::ReplayDetected)
        ));
    }

    #[test]
    fn failed_decryption_does_not_consume_message_id() {
        let receiver = make_receiver();
        let sender = make_sender();

        let packet = make_packet(&receiver, &sender, b"replay test", b"correct-metadata");

        let mut cache = ReplayCache::new(100).unwrap();

        assert!(
            decrypt_for_recipient(
                &receiver,
                sender.public_key_der(),
                &packet,
                b"wrong-metadata",
                &mut cache,
            )
            .is_err()
        );

        // Correct metadata can still authenticate the same packet.
        assert!(
            decrypt_for_recipient(
                &receiver,
                sender.public_key_der(),
                &packet,
                b"correct-metadata",
                &mut cache,
            )
            .is_ok()
        );
    }

    #[test]
    fn replay_cache_evicts_oldest_entry() {
        let mut cache = ReplayCache::new(2).unwrap();

        let first = [1u8; MESSAGE_ID_LEN];
        let second = [2u8; MESSAGE_ID_LEN];
        let third = [3u8; MESSAGE_ID_LEN];

        cache.remember(first);
        cache.remember(second);
        cache.remember(third);

        assert!(!cache.contains(&first));
        assert!(cache.contains(&second));
        assert!(cache.contains(&third));
    }

    #[test]
    fn rejects_zero_capacity_replay_cache() {
        assert!(matches!(
            ReplayCache::new(0),
            Err(CryptoError::InvalidReplayCacheCapacity)
        ));
    }

    #[test]
    fn rejects_unsupported_protocol_version() {
        let receiver = make_receiver();
        let sender = make_sender();

        let mut packet = make_packet(&receiver, &sender, b"message", b"metadata");

        packet.version = 2;

        let mut cache = ReplayCache::new(100).unwrap();

        assert!(matches!(
            decrypt_for_recipient(
                &receiver,
                sender.public_key_der(),
                &packet,
                b"metadata",
                &mut cache,
            ),
            Err(CryptoError::UnsupportedVersion)
        ));
    }

    #[test]
    fn rejects_invalid_packet_magic() {
        let receiver = make_receiver();
        let sender = make_sender();

        let packet = make_packet(&receiver, &sender, b"message", b"metadata");

        let mut bytes = packet.to_bytes().unwrap();
        bytes[0] ^= 1;

        assert!(matches!(
            EncryptedPacket::from_bytes(&bytes),
            Err(CryptoError::InvalidPacketFormat)
        ));
    }

    #[test]
    fn rejects_truncated_packet() {
        let receiver = make_receiver();
        let sender = make_sender();

        let packet = make_packet(&receiver, &sender, b"message", b"metadata");

        let mut bytes = packet.to_bytes().unwrap();
        bytes.pop();

        assert!(matches!(
            EncryptedPacket::from_bytes(&bytes),
            Err(CryptoError::InvalidPacketFormat)
        ));
    }

    #[test]
    fn rejects_packet_with_trailing_bytes() {
        let receiver = make_receiver();
        let sender = make_sender();

        let packet = make_packet(&receiver, &sender, b"message", b"metadata");

        let mut bytes = packet.to_bytes().unwrap();
        bytes.push(0);

        assert!(matches!(
            EncryptedPacket::from_bytes(&bytes),
            Err(CryptoError::InvalidPacketFormat)
        ));
    }

    #[test]
    fn supports_empty_message() {
        let receiver = make_receiver();
        let sender = make_sender();

        let packet = make_packet(&receiver, &sender, b"", b"empty-message");

        let mut cache = ReplayCache::new(100).unwrap();

        let decrypted = decrypt_for_recipient(
            &receiver,
            sender.public_key_der(),
            &packet,
            b"empty-message",
            &mut cache,
        )
        .unwrap();

        assert!(decrypted.is_empty());
    }

    #[test]
    fn rejects_oversized_plaintext() {
        let receiver = make_receiver();
        let sender = make_sender();

        let plaintext = vec![0u8; MAX_PLAINTEXT_LEN + 1];

        assert!(matches!(
            encrypt_for_recipient(&receiver.public_key, &sender, &plaintext, b"metadata",),
            Err(CryptoError::PacketTooLarge)
        ));
    }

    #[test]
    fn rejects_oversized_associated_data() {
        let receiver = make_receiver();
        let sender = make_sender();

        let aad = vec![0u8; MAX_ASSOCIATED_DATA_LEN + 1];

        assert!(matches!(
            encrypt_for_recipient(&receiver.public_key, &sender, b"message", &aad,),
            Err(CryptoError::PacketTooLarge)
        ));
    }
}
