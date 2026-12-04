//! Python extension module `pqckit._native`. The public API lives in `python/pqckit/__init__.py`.

use pqckit_core::bindings as api;
use pqckit_core::{encoding, Error};
use pyo3::create_exception;
use pyo3::exceptions::PyException;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};

create_exception!(
    _native,
    PQCError,
    PyException,
    "Base class of every pqckit error."
);

fn py_error(error: Error) -> PyErr {
    PQCError::new_err((error.code(), error.to_string()))
}

type PyResult<T> = Result<T, PyErr>;

fn bytes<'py>(py: Python<'py>, data: &[u8]) -> Bound<'py, PyBytes> {
    PyBytes::new(py, data)
}

#[pyfunction]
fn generate_key_pair(algorithm: &str) -> PyResult<(String, String)> {
    let (public, private) = api::generate_key_pair(algorithm).map_err(py_error)?;
    Ok((public, private.to_string()))
}

#[pyfunction]
fn generate_signing_key_pair(algorithm: &str) -> PyResult<(String, String)> {
    let (public, private) = api::generate_signing_key_pair(algorithm).map_err(py_error)?;
    Ok((public, private.to_string()))
}

#[pyfunction]
fn encrypt<'py>(
    py: Python<'py>,
    data: &[u8],
    public_key: &str,
    context: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let out = py
        .detach(|| api::encrypt(data, public_key, context))
        .map_err(py_error)?;
    Ok(bytes(py, &out))
}

#[pyfunction]
fn encrypt_to_text(
    py: Python<'_>,
    data: &[u8],
    public_key: &str,
    context: &[u8],
) -> PyResult<String> {
    py.detach(|| api::encrypt(data, public_key, context))
        .map(|c| encoding::ciphertext_to_text(&c))
        .map_err(py_error)
}

#[pyfunction]
fn decrypt<'py>(
    py: Python<'py>,
    ciphertext: &[u8],
    private_key: &str,
    context: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let out = py
        .detach(|| api::decrypt(ciphertext, private_key, context))
        .map_err(py_error)?;
    Ok(bytes(py, &out))
}

#[pyfunction]
fn encrypt_file(
    py: Python<'_>,
    source: &str,
    destination: &str,
    public_key: &str,
    context: &[u8],
) -> PyResult<u64> {
    let key = pqckit_core::PublicKey::from_text(public_key).map_err(py_error)?;
    py.detach(|| pqckit_core::io::encrypt_file(source, destination, &key, context))
        .map_err(py_error)
}

#[pyfunction]
fn decrypt_file(
    py: Python<'_>,
    source: &str,
    destination: &str,
    private_key: &str,
    context: &[u8],
) -> PyResult<u64> {
    let key = pqckit_core::PrivateKey::from_text(private_key).map_err(py_error)?;
    py.detach(|| pqckit_core::io::decrypt_file(source, destination, &key, context))
        .map_err(py_error)
}

#[pyfunction]
fn sign<'py>(
    py: Python<'py>,
    message: &[u8],
    private_key: &str,
    context: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let out = py
        .detach(|| api::sign(message, private_key, context))
        .map_err(py_error)?;
    Ok(bytes(py, &out))
}

#[pyfunction]
fn verify(
    py: Python<'_>,
    message: &[u8],
    signature: &[u8],
    public_key: &str,
    context: &[u8],
) -> PyResult<bool> {
    py.detach(|| api::verify(message, signature, public_key, context))
        .map_err(py_error)
}

#[pyfunction]
fn encapsulate<'py>(
    py: Python<'py>,
    public_key: &str,
) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
    let (secret, ciphertext) = api::encapsulate(public_key).map_err(py_error)?;
    Ok((bytes(py, &secret), bytes(py, &ciphertext)))
}

#[pyfunction]
fn decapsulate<'py>(
    py: Python<'py>,
    ciphertext: &[u8],
    private_key: &str,
) -> PyResult<Bound<'py, PyBytes>> {
    let secret = api::decapsulate(ciphertext, private_key).map_err(py_error)?;
    Ok(bytes(py, &secret))
}

#[pyfunction]
fn derive_key<'py>(
    py: Python<'py>,
    secret: &[u8],
    salt: &[u8],
    info: &[u8],
    length: usize,
) -> PyResult<Bound<'py, PyBytes>> {
    let key = pqckit_core::derive_key(secret, salt, info, length).map_err(py_error)?;
    Ok(bytes(py, &key))
}

#[pyfunction]
fn symmetric_encrypt<'py>(
    py: Python<'py>,
    data: &[u8],
    key: &[u8],
    aad: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let out = pqckit_core::symmetric_encrypt(data, key, aad).map_err(py_error)?;
    Ok(bytes(py, &out))
}

#[pyfunction]
fn symmetric_decrypt<'py>(
    py: Python<'py>,
    ciphertext: &[u8],
    key: &[u8],
    aad: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let out = pqckit_core::symmetric_decrypt(ciphertext, key, aad).map_err(py_error)?;
    Ok(bytes(py, &out))
}

#[pyfunction]
fn random_bytes<'py>(py: Python<'py>, length: usize) -> PyResult<Bound<'py, PyBytes>> {
    let out = pqckit_core::random_bytes(length).map_err(py_error)?;
    Ok(bytes(py, &out))
}

#[pyfunction]
fn public_key_from_private(private_key: &str) -> PyResult<String> {
    api::public_key_from_private(private_key).map_err(py_error)
}

#[pyfunction]
fn key_info<'py>(py: Python<'py>, key: &str) -> PyResult<Bound<'py, PyDict>> {
    let info = api::key_info(key).map_err(py_error)?;
    let dict = PyDict::new(py);
    dict.set_item("type", info.kind)?;
    dict.set_item("algorithm", info.algorithm)?;
    dict.set_item("usage", info.usage)?;
    dict.set_item("fingerprint", info.fingerprint)?;
    Ok(dict)
}

#[pyfunction]
fn export_key<'py>(py: Python<'py>, key: &str, format: &str) -> PyResult<Bound<'py, PyBytes>> {
    let out = api::export_key(key, format).map_err(py_error)?;
    Ok(bytes(py, &out))
}

#[pyfunction]
fn import_key(data: &[u8], format: &str, kind: &str, algorithm: &str) -> PyResult<String> {
    api::import_key(data, format, kind, algorithm)
        .map(|k| k.to_string())
        .map_err(py_error)
}

#[pyfunction]
fn base64url_encode(data: &[u8]) -> String {
    encoding::base64url_encode(data)
}

#[pyfunction]
fn base64url_decode<'py>(py: Python<'py>, text: &str) -> PyResult<Bound<'py, PyBytes>> {
    let out = encoding::base64url_decode(text).map_err(py_error)?;
    Ok(bytes(py, &out))
}

#[pyfunction]
fn algorithms(py: Python<'_>) -> PyResult<Vec<Bound<'_, PyDict>>> {
    api::algorithms()
        .into_iter()
        .map(|a| {
            let dict = PyDict::new(py);
            dict.set_item("name", a.name)?;
            dict.set_item("usage", a.usage)?;
            dict.set_item("standard", a.standard)?;
            dict.set_item("security_category", a.security_category)?;
            dict.set_item("is_default", a.is_default)?;
            dict.set_item("is_hybrid", a.is_hybrid)?;
            dict.set_item("public_key_bytes", a.public_key_len)?;
            dict.set_item("private_key_bytes", a.private_key_len)?;
            let output = if a.usage == "signing" {
                "signature_bytes"
            } else {
                "ciphertext_bytes"
            };
            dict.set_item(output, a.output_len)?;
            Ok(dict)
        })
        .collect()
}

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("PQCError", m.py().get_type::<PQCError>())?;
    m.add("VERSION", pqckit_core::VERSION)?;
    m.add_function(wrap_pyfunction!(generate_key_pair, m)?)?;
    m.add_function(wrap_pyfunction!(generate_signing_key_pair, m)?)?;
    m.add_function(wrap_pyfunction!(encrypt, m)?)?;
    m.add_function(wrap_pyfunction!(encrypt_to_text, m)?)?;
    m.add_function(wrap_pyfunction!(decrypt, m)?)?;
    m.add_function(wrap_pyfunction!(encrypt_file, m)?)?;
    m.add_function(wrap_pyfunction!(decrypt_file, m)?)?;
    m.add_function(wrap_pyfunction!(sign, m)?)?;
    m.add_function(wrap_pyfunction!(verify, m)?)?;
    m.add_function(wrap_pyfunction!(encapsulate, m)?)?;
    m.add_function(wrap_pyfunction!(decapsulate, m)?)?;
    m.add_function(wrap_pyfunction!(derive_key, m)?)?;
    m.add_function(wrap_pyfunction!(symmetric_encrypt, m)?)?;
    m.add_function(wrap_pyfunction!(symmetric_decrypt, m)?)?;
    m.add_function(wrap_pyfunction!(random_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(public_key_from_private, m)?)?;
    m.add_function(wrap_pyfunction!(key_info, m)?)?;
    m.add_function(wrap_pyfunction!(export_key, m)?)?;
    m.add_function(wrap_pyfunction!(import_key, m)?)?;
    m.add_function(wrap_pyfunction!(base64url_encode, m)?)?;
    m.add_function(wrap_pyfunction!(base64url_decode, m)?)?;
    m.add_function(wrap_pyfunction!(algorithms, m)?)?;
    Ok(())
}
