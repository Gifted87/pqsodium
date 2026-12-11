use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use pqsodium_core::{
    decrypt as core_decrypt, decrypt_with_keyring, encrypt as core_encrypt,
    generate_encryption_keypair as core_gen_enc, generate_signing_keypair as core_gen_sig,
    sign as core_sign, verify as core_verify, EncryptionPublicKey, EncryptionSecretKey, KeyRing,
    SigningPublicKey, SigningSecretKey,
};

fn to_py_err(err: pqsodium_core::CryptoError) -> PyErr {
    PyValueError::new_err(err.to_string())
}

#[pyclass(name = "KeyRing")]
pub struct PyKeyRing {
    inner: KeyRing,
}

#[pymethods]
impl PyKeyRing {
    #[new]
    fn new() -> Self {
        Self {
            inner: KeyRing::new(),
        }
    }

    #[pyo3(signature = (secret_key, public_key=None))]
    fn add_key(&mut self, secret_key: &[u8], public_key: Option<&[u8]>) -> PyResult<()> {
        let mut sk = EncryptionSecretKey::from_bytes(secret_key).map_err(to_py_err)?;
        if let Some(pk_bytes) = public_key {
            let pk = EncryptionPublicKey::from_bytes(pk_bytes).map_err(to_py_err)?;
            sk = sk.with_key_id(pk.key_id());
        }
        self.inner.add_key(sk);
        Ok(())
    }
}

#[pyfunction]
fn generate_encryption_keypair<'py>(
    py: Python<'py>,
) -> (Bound<'py, PyBytes>, Bound<'py, PyBytes>) {
    let kp = core_gen_enc();
    (
        PyBytes::new(py, kp.public.as_bytes()),
        PyBytes::new(py, kp.secret.as_bytes()),
    )
}

#[pyfunction]
fn generate_signing_keypair<'py>(py: Python<'py>) -> (Bound<'py, PyBytes>, Bound<'py, PyBytes>) {
    let kp = core_gen_sig();
    (
        PyBytes::new(py, kp.public.as_bytes()),
        PyBytes::new(py, kp.secret.as_bytes()),
    )
}

#[pyfunction]
#[pyo3(signature = (plaintext, recipient_public_key, associated_data=None))]
fn encrypt<'py>(
    py: Python<'py>,
    plaintext: &[u8],
    recipient_public_key: &[u8],
    associated_data: Option<&[u8]>,
) -> PyResult<Bound<'py, PyBytes>> {
    let pk = EncryptionPublicKey::from_bytes(recipient_public_key).map_err(to_py_err)?;
    let ct = core_encrypt(plaintext, &pk, associated_data.unwrap_or(&[])).map_err(to_py_err)?;
    Ok(PyBytes::new(py, &ct))
}

#[pyfunction]
#[pyo3(signature = (ciphertext, recipient_secret_key, associated_data=None))]
fn decrypt<'py>(
    py: Python<'py>,
    ciphertext: &[u8],
    recipient_secret_key: &Bound<'py, PyAny>,
    associated_data: Option<&[u8]>,
) -> PyResult<Bound<'py, PyBytes>> {
    let aad = associated_data.unwrap_or(&[]);
    if let Ok(ring) = recipient_secret_key.extract::<PyRef<'_, PyKeyRing>>() {
        let pt = decrypt_with_keyring(ciphertext, &ring.inner, aad).map_err(to_py_err)?;
        return Ok(PyBytes::new(py, &pt));
    }
    let sk_bytes: &[u8] = recipient_secret_key.extract()?;
    let sk = EncryptionSecretKey::from_bytes(sk_bytes).map_err(to_py_err)?;
    let pt = core_decrypt(ciphertext, &sk, aad).map_err(to_py_err)?;
    Ok(PyBytes::new(py, &pt))
}

#[pyfunction]
fn sign<'py>(
    py: Python<'py>,
    message: &[u8],
    signing_secret_key: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let sk = SigningSecretKey::from_bytes(signing_secret_key).map_err(to_py_err)?;
    let sig = core_sign(message, &sk).map_err(to_py_err)?;
    Ok(PyBytes::new(py, &sig))
}

#[pyfunction]
fn verify(message: &[u8], signature: &[u8], verifying_public_key: &[u8]) -> PyResult<bool> {
    let pk = SigningPublicKey::from_bytes(verifying_public_key).map_err(to_py_err)?;
    Ok(core_verify(message, signature, &pk).is_ok())
}

#[pymodule]
fn _pqsodium(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyKeyRing>()?;
    m.add_function(wrap_pyfunction!(generate_encryption_keypair, m)?)?;
    m.add_function(wrap_pyfunction!(generate_signing_keypair, m)?)?;
    m.add_function(wrap_pyfunction!(encrypt, m)?)?;
    m.add_function(wrap_pyfunction!(decrypt, m)?)?;
    m.add_function(wrap_pyfunction!(sign, m)?)?;
    m.add_function(wrap_pyfunction!(verify, m)?)?;
    Ok(())
}
