use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use quantumshield_core as core;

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

#[pymodule]
fn _native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<PyKeyPair>()?;
    module.add_class::<PySigningIdentity>()?;
    module.add_class::<PyReplayCache>()?;
    module.add_function(wrap_pyfunction!(encrypt_for_recipient, module)?)?;
    module.add_function(wrap_pyfunction!(decrypt_for_recipient, module)?)?;
    Ok(())
}
