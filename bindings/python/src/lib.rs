use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use quantumshield_core as core;
use std::sync::Mutex;

fn map_crypto_error(error: core::CryptoError) -> PyErr {
    PyRuntimeError::new_err(format!("QUANTUMSHIELD operation failed: {error:?}"))
}

#[pyclass(name = "KeyPair")]
struct PyKeyPair {
    inner: core::KeyPair,
}

#[pymethods]
impl PyKeyPair {
    #[staticmethod]
    fn generate() -> PyResult<Self> {
        let inner = core::generate_keypair().map_err(map_crypto_error)?;
        Ok(Self { inner })
    }

    #[getter]
    fn public_key(&self) -> Vec<u8> {
        self.inner.public_key.clone()
    }

    fn store_in_os_keyring(&self, identity_id: &str) -> PyResult<()> {
        self.inner
            .store_in_os_keyring(identity_id)
            .map_err(map_crypto_error)
    }

    #[staticmethod]
    fn load_from_os_keyring(identity_id: &str) -> PyResult<Self> {
        let inner = core::KeyPair::load_from_os_keyring(identity_id).map_err(map_crypto_error)?;
        Ok(Self { inner })
    }

    #[staticmethod]
    fn delete_from_os_keyring(identity_id: &str) -> PyResult<()> {
        core::KeyPair::delete_from_os_keyring(identity_id).map_err(map_crypto_error)
    }
}

#[pyclass(name = "SigningIdentity")]
struct PySigningIdentity {
    inner: core::SigningIdentity,
}

#[pymethods]
impl PySigningIdentity {
    #[staticmethod]
    fn generate() -> PyResult<Self> {
        let inner = core::SigningIdentity::generate().map_err(map_crypto_error)?;
        Ok(Self { inner })
    }

    #[getter]
    fn public_key_der(&self) -> Vec<u8> {
        self.inner.public_key_der().to_vec()
    }

    fn store_in_os_keyring(&self, identity_id: &str) -> PyResult<()> {
        self.inner
            .store_in_os_keyring(identity_id)
            .map_err(map_crypto_error)
    }

    #[staticmethod]
    fn load_from_os_keyring(identity_id: &str) -> PyResult<Self> {
        let inner = core::SigningIdentity::load_from_os_keyring(identity_id)
            .map_err(map_crypto_error)?;
        Ok(Self { inner })
    }

    #[staticmethod]
    fn delete_from_os_keyring(identity_id: &str) -> PyResult<()> {
        core::SigningIdentity::delete_from_os_keyring(identity_id).map_err(map_crypto_error)
    }

    /// Create a signature authorizing a sender-key rotation.
    fn sign_key_rotation(
        &self,
        sender_id: &str,
        old_key_id: &str,
        new_key_id: &str,
        new_public_key_der: &[u8],
        not_before: i64,
        not_after: i64,
    ) -> PyResult<Vec<u8>> {
        let rotation = core::security::SenderKeyRotation {
            sender_id,
            old_key_id,
            new_key_id,
            new_public_key_der,
            not_before,
            not_after,
        };
        self.inner
            .sign_key_rotation(&rotation)
            .map_err(map_crypto_error)
    }

    /// Create a signed revocation request for a currently trusted key.
    fn sign_key_revocation(&self, sender_id: &str, key_id: &str) -> PyResult<Vec<u8>> {
        self.inner
            .sign_key_revocation(sender_id, key_id)
            .map_err(map_crypto_error)
    }
}

#[pyclass(name = "ReplayCache")]
struct PyReplayCache {
    inner: core::ReplayCache,
}

#[pymethods]
impl PyReplayCache {
    #[new]
    fn new(capacity: usize) -> PyResult<Self> {
        let inner = core::ReplayCache::new(capacity).map_err(map_crypto_error)?;
        Ok(Self { inner })
    }
}

/// Durable SQLite replay state. Keep this database on durable local storage
/// and protect it with OS-level access controls and backups.
#[pyclass(name = "PersistentReplayStore")]
struct PyPersistentReplayStore {
    inner: Mutex<core::security::PersistentReplayStore>,
}

#[pymethods]
impl PyPersistentReplayStore {
    #[staticmethod]
    fn open(path: &str) -> PyResult<Self> {
        let inner = core::security::PersistentReplayStore::open(path).map_err(map_crypto_error)?;
        Ok(Self {
            inner: Mutex::new(inner),
        })
    }
}

/// Persistent sender trust registry. Initial pins must be authenticated
/// out-of-band; never trust a key merely because it arrived in an envelope.
#[pyclass(name = "TrustedSenderRegistry")]
struct PyTrustedSenderRegistry {
    inner: Mutex<core::security::TrustedSenderRegistry>,
}

#[pymethods]
impl PyTrustedSenderRegistry {
    #[staticmethod]
    fn open(path: &str) -> PyResult<Self> {
        let inner = core::security::TrustedSenderRegistry::open(path).map_err(map_crypto_error)?;
        Ok(Self {
            inner: Mutex::new(inner),
        })
    }

    fn pin_sender(
        &mut self,
        sender_id: &str,
        key_id: &str,
        public_key_der: &[u8],
        not_before: i64,
        not_after: i64,
    ) -> PyResult<()> {
        self.inner
            .lock()
            .map_err(|_| PyRuntimeError::new_err("QUANTUMSHIELD registry lock poisoned"))?
            .pin_sender(sender_id, key_id, public_key_der, not_before, not_after)
            .map_err(map_crypto_error)
    }

    fn rotate_sender_key(
        &mut self,
        sender_id: &str,
        old_key_id: &str,
        new_key_id: &str,
        new_public_key_der: &[u8],
        not_before: i64,
        not_after: i64,
        old_key_signature: &[u8],
    ) -> PyResult<()> {
        let rotation = core::security::SenderKeyRotation {
            sender_id,
            old_key_id,
            new_key_id,
            new_public_key_der,
            not_before,
            not_after,
        };
        self.inner
            .lock()
            .map_err(|_| PyRuntimeError::new_err("QUANTUMSHIELD registry lock poisoned"))?
            .rotate_sender_key(&rotation, old_key_signature)
            .map_err(map_crypto_error)
    }

    fn revoke_sender_key(
        &mut self,
        sender_id: &str,
        key_id: &str,
        revocation_signature: &[u8],
    ) -> PyResult<()> {
        self.inner
            .lock()
            .map_err(|_| PyRuntimeError::new_err("QUANTUMSHIELD registry lock poisoned"))?
            .revoke_sender_key(sender_id, key_id, revocation_signature)
            .map_err(map_crypto_error)
    }

    /// Call only after authenticating an administrator through a separate
    /// trusted control plane. This method does not authenticate the caller.
    fn revoke_sender_key_out_of_band(&mut self, sender_id: &str, key_id: &str) -> PyResult<()> {
        self.inner
            .lock()
            .map_err(|_| PyRuntimeError::new_err("QUANTUMSHIELD registry lock poisoned"))?
            .revoke_sender_key_out_of_band(sender_id, key_id)
            .map_err(map_crypto_error)
    }

    fn resolve_key(
        &self,
        sender_id: &str,
        key_id: &str,
        now: i64,
        allow_retired: bool,
    ) -> PyResult<Vec<u8>> {
        self.inner
            .lock()
            .map_err(|_| PyRuntimeError::new_err("QUANTUMSHIELD registry lock poisoned"))?
            .resolve_key(sender_id, key_id, now, allow_retired)
            .map_err(map_crypto_error)
    }
}

#[pyfunction]
fn encrypt_for_recipient(
    recipient_public_key: &[u8],
    sender_identity: PyRef<'_, PySigningIdentity>,
    plaintext: &[u8],
    associated_data: &[u8],
) -> PyResult<Vec<u8>> {
    let packet = core::encrypt_for_recipient(
        recipient_public_key,
        &sender_identity.inner,
        plaintext,
        associated_data,
    )
    .map_err(map_crypto_error)?;

    packet.to_bytes().map_err(map_crypto_error)
}

#[pyfunction]
fn decrypt_for_recipient(
    recipient_keypair: PyRef<'_, PyKeyPair>,
    trusted_sender_public_key_der: &[u8],
    packet_bytes: &[u8],
    associated_data: &[u8],
    mut replay_cache: PyRefMut<'_, PyReplayCache>,
) -> PyResult<Vec<u8>> {
    let packet = core::EncryptedPacket::from_bytes(packet_bytes).map_err(map_crypto_error)?;

    core::decrypt_for_recipient(
        &recipient_keypair.inner,
        trusted_sender_public_key_der,
        &packet,
        associated_data,
        &mut replay_cache.inner,
    )
    .map_err(map_crypto_error)
}

/// Encrypt and sign a protocol-v2 envelope. created_at/expires_at are Unix
/// seconds; callers should obtain them from a trusted system clock.
#[pyfunction]
fn encrypt_for_recipient_v2(
    recipient_public_key: &[u8],
    sender_identity: PyRef<'_, PySigningIdentity>,
    sender_id: &str,
    sender_key_id: &str,
    created_at: i64,
    expires_at: i64,
    plaintext: &[u8],
    associated_data: &[u8],
) -> PyResult<Vec<u8>> {
    let metadata = core::security::V2EnvelopeMetadata {
        sender_id,
        sender_key_id,
        created_at,
        expires_at,
    };
    let envelope = core::security::encrypt_for_recipient_v2(
        recipient_public_key,
        &sender_identity.inner,
        metadata,
        plaintext,
        associated_data,
    )
    .map_err(map_crypto_error)?;

    envelope.to_bytes().map_err(map_crypto_error)
}

/// Verify sender trust, envelope signature and expiry, then decrypt while
/// atomically recording replay state in the persistent SQLite store.
#[pyfunction]
fn decrypt_for_recipient_v2(
    recipient_keypair: PyRef<'_, PyKeyPair>,
    registry: PyRef<'_, PyTrustedSenderRegistry>,
    envelope_bytes: &[u8],
    now: i64,
    associated_data: &[u8],
    replay_store: PyRefMut<'_, PyPersistentReplayStore>,
) -> PyResult<Vec<u8>> {
    let envelope = core::security::ProtocolV2Packet::from_bytes(envelope_bytes)
        .map_err(map_crypto_error)?;
    let registry = registry
        .inner
        .lock()
        .map_err(|_| PyRuntimeError::new_err("QUANTUMSHIELD registry lock poisoned"))?;
    let mut replay_store = replay_store
        .inner
        .lock()
        .map_err(|_| PyRuntimeError::new_err("QUANTUMSHIELD replay-store lock poisoned"))?;

    core::security::decrypt_for_recipient_v2(
        &recipient_keypair.inner,
        &registry,
        &envelope,
        now,
        associated_data,
        &mut replay_store,
    )
    .map_err(map_crypto_error)
}

#[pymodule]
fn _native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<PyKeyPair>()?;
    module.add_class::<PySigningIdentity>()?;
    module.add_class::<PyReplayCache>()?;
    module.add_class::<PyPersistentReplayStore>()?;
    module.add_class::<PyTrustedSenderRegistry>()?;
    module.add_function(wrap_pyfunction!(encrypt_for_recipient, module)?)?;
    module.add_function(wrap_pyfunction!(decrypt_for_recipient, module)?)?;
    module.add_function(wrap_pyfunction!(encrypt_for_recipient_v2, module)?)?;
    module.add_function(wrap_pyfunction!(decrypt_for_recipient_v2, module)?)?;
    Ok(())
}
