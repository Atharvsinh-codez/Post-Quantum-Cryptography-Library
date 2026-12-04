//! C ABI for pqckit. The matching header is `include/pqckit.h`.
//!
//! Conventions:
//! * Every function returns a `PQC_*` status code; `PQC_OK` (0) means success.
//! * Keys are NUL-terminated UTF-8 strings (`pqpk_...`, `pqsk_...`).
//! * Output buffers are allocated by pqckit and must be released with `pqc_buffer_free`, which
//!   wipes them first. Every buffer is followed by a NUL byte that is not counted in `len`, so
//!   text outputs can be used as C strings. On error, output buffers are left empty.
//! * `pqc_last_error()` describes the last error on the calling thread. It never contains key
//!   material.

#![allow(clippy::missing_safety_doc)]

#[cfg(feature = "jni")]
mod jni_bindings;

use pqckit_core::bindings as api;
use pqckit_core::{encoding, Error};
use std::cell::RefCell;
use std::ffi::{c_char, CStr, CString};
use std::ptr;

pub const PQC_OK: i32 = 0;
pub const PQC_ERR_UNSUPPORTED_ALGORITHM: i32 = 1;
pub const PQC_ERR_INVALID_KEY: i32 = 2;
pub const PQC_ERR_WRONG_KEY_TYPE: i32 = 3;
pub const PQC_ERR_INVALID_CIPHERTEXT: i32 = 4;
pub const PQC_ERR_UNSUPPORTED_VERSION: i32 = 5;
pub const PQC_ERR_DECRYPTION_FAILED: i32 = 6;
pub const PQC_ERR_INVALID_INPUT: i32 = 7;
pub const PQC_ERR_RANDOM_FAILURE: i32 = 8;
pub const PQC_ERR_IO: i32 = 9;
pub const PQC_ERR_NULL_POINTER: i32 = 10;
pub const PQC_ERR_INTERNAL: i32 = 11;

/// A byte buffer owned by pqckit.
#[repr(C)]
pub struct PqcBuffer {
    pub data: *mut u8,
    pub len: usize,
}

thread_local! {
    static LAST_ERROR: RefCell<CString> = RefCell::new(CString::default());
}

fn set_last_error(message: &str) {
    let message = CString::new(message.replace('\0', " ")).unwrap_or_default();
    LAST_ERROR.with(|e| *e.borrow_mut() = message);
}

pub(crate) fn status(error: &Error) -> i32 {
    match error {
        Error::UnsupportedAlgorithm(_) => PQC_ERR_UNSUPPORTED_ALGORITHM,
        Error::InvalidKey(_) => PQC_ERR_INVALID_KEY,
        Error::WrongKeyType { .. } => PQC_ERR_WRONG_KEY_TYPE,
        Error::InvalidCiphertext(_) => PQC_ERR_INVALID_CIPHERTEXT,
        Error::UnsupportedVersion(_) => PQC_ERR_UNSUPPORTED_VERSION,
        Error::DecryptionFailed => PQC_ERR_DECRYPTION_FAILED,
        Error::InvalidInput(_) => PQC_ERR_INVALID_INPUT,
        Error::Random => PQC_ERR_RANDOM_FAILURE,
        Error::Io(_) => PQC_ERR_IO,
    }
}

struct Failure(i32, String);

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Failure(status(&error), error.to_string())
    }
}

fn null_pointer(name: &str) -> Failure {
    Failure(PQC_ERR_NULL_POINTER, format!("{name} must not be NULL"))
}

/// Run `body`, converting errors and panics into status codes.
fn guard(body: impl FnOnce() -> Result<(), Failure>) -> i32 {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(body)) {
        Ok(Ok(())) => PQC_OK,
        Ok(Err(Failure(code, message))) => {
            set_last_error(&message);
            code
        }
        Err(_) => {
            set_last_error("internal error");
            PQC_ERR_INTERNAL
        }
    }
}

unsafe fn slice<'a>(data: *const u8, len: usize, name: &str) -> Result<&'a [u8], Failure> {
    if len == 0 {
        return Ok(&[]);
    }
    if data.is_null() {
        return Err(null_pointer(name));
    }
    Ok(std::slice::from_raw_parts(data, len))
}

unsafe fn string<'a>(text: *const c_char, name: &str) -> Result<&'a str, Failure> {
    if text.is_null() {
        return Err(null_pointer(name));
    }
    CStr::from_ptr(text)
        .to_str()
        .map_err(|_| Failure(PQC_ERR_INVALID_INPUT, format!("{name} is not valid UTF-8")))
}

unsafe fn optional_string<'a>(text: *const c_char, name: &str) -> Result<&'a str, Failure> {
    if text.is_null() {
        Ok("")
    } else {
        string(text, name)
    }
}

unsafe fn out<'a>(buffer: *mut PqcBuffer, name: &str) -> Result<&'a mut PqcBuffer, Failure> {
    let buffer = buffer.as_mut().ok_or_else(|| null_pointer(name))?;
    *buffer = PqcBuffer {
        data: ptr::null_mut(),
        len: 0,
    };
    Ok(buffer)
}

fn fill(buffer: &mut PqcBuffer, bytes: &[u8]) {
    let mut owned = Vec::with_capacity(bytes.len() + 1);
    owned.extend_from_slice(bytes);
    owned.push(0);
    buffer.len = bytes.len();
    buffer.data = Box::into_raw(owned.into_boxed_slice()).cast::<u8>();
}

/// Release a buffer returned by pqckit. The contents are wiped first. Safe to call on an empty
/// buffer or twice.
#[no_mangle]
pub unsafe extern "C" fn pqc_buffer_free(buffer: *mut PqcBuffer) {
    let Some(buffer) = buffer.as_mut() else {
        return;
    };
    if !buffer.data.is_null() {
        let mut boxed = Box::from_raw(ptr::slice_from_raw_parts_mut(buffer.data, buffer.len + 1));
        for byte in boxed.iter_mut() {
            ptr::write_volatile(byte, 0);
        }
        drop(boxed);
    }
    *buffer = PqcBuffer {
        data: ptr::null_mut(),
        len: 0,
    };
}

/// Description of the last error on this thread, or an empty string. Valid until the next
/// pqckit call on the same thread.
#[no_mangle]
pub extern "C" fn pqc_last_error() -> *const c_char {
    LAST_ERROR.with(|e| e.borrow().as_ptr())
}

/// Stable name of a status code, for example `"DECRYPTION_FAILED"`.
#[no_mangle]
pub extern "C" fn pqc_status_name(status: i32) -> *const c_char {
    let name: &'static CStr = match status {
        PQC_OK => c"OK",
        PQC_ERR_UNSUPPORTED_ALGORITHM => c"UNSUPPORTED_ALGORITHM",
        PQC_ERR_INVALID_KEY => c"INVALID_KEY",
        PQC_ERR_WRONG_KEY_TYPE => c"WRONG_KEY_TYPE",
        PQC_ERR_INVALID_CIPHERTEXT => c"INVALID_CIPHERTEXT",
        PQC_ERR_UNSUPPORTED_VERSION => c"UNSUPPORTED_VERSION",
        PQC_ERR_DECRYPTION_FAILED => c"DECRYPTION_FAILED",
        PQC_ERR_INVALID_INPUT => c"INVALID_INPUT",
        PQC_ERR_RANDOM_FAILURE => c"RANDOM_FAILURE",
        PQC_ERR_IO => c"IO_ERROR",
        PQC_ERR_NULL_POINTER => c"NULL_POINTER",
        _ => c"INTERNAL_ERROR",
    };
    name.as_ptr()
}

/// Library version, for example `"0.1.0"`.
#[no_mangle]
pub extern "C" fn pqc_version() -> *const c_char {
    static VERSION: &CStr =
        match CStr::from_bytes_with_nul(concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes()) {
            Ok(v) => v,
            Err(_) => c"unknown",
        };
    VERSION.as_ptr()
}

/// Generate an encryption key pair. `algorithm` may be NULL for ML-KEM-768.
#[no_mangle]
pub unsafe extern "C" fn pqc_generate_key_pair(
    algorithm: *const c_char,
    public_key: *mut PqcBuffer,
    private_key: *mut PqcBuffer,
) -> i32 {
    guard(|| {
        let algorithm = optional_string(algorithm, "algorithm")?;
        let (public_out, private_out) = (
            out(public_key, "public_key")?,
            out(private_key, "private_key")?,
        );
        let (public, private) = api::generate_key_pair(algorithm)?;
        fill(public_out, public.as_bytes());
        fill(private_out, private.as_bytes());
        Ok(())
    })
}

/// Generate a signing key pair. `algorithm` may be NULL for ML-DSA-65.
#[no_mangle]
pub unsafe extern "C" fn pqc_generate_signing_key_pair(
    algorithm: *const c_char,
    public_key: *mut PqcBuffer,
    private_key: *mut PqcBuffer,
) -> i32 {
    guard(|| {
        let algorithm = optional_string(algorithm, "algorithm")?;
        let (public_out, private_out) = (
            out(public_key, "public_key")?,
            out(private_key, "private_key")?,
        );
        let (public, private) = api::generate_signing_key_pair(algorithm)?;
        fill(public_out, public.as_bytes());
        fill(private_out, private.as_bytes());
        Ok(())
    })
}

/// Encrypt to a public key. Writes the binary ciphertext, or the text form (`pqct_...`) when
/// `as_text` is non-zero.
#[no_mangle]
pub unsafe extern "C" fn pqc_encrypt(
    data: *const u8,
    data_len: usize,
    public_key: *const c_char,
    context: *const u8,
    context_len: usize,
    as_text: i32,
    ciphertext: *mut PqcBuffer,
) -> i32 {
    guard(|| {
        let output = out(ciphertext, "ciphertext")?;
        let result = api::encrypt(
            slice(data, data_len, "data")?,
            string(public_key, "public_key")?,
            slice(context, context_len, "context")?,
        )?;
        if as_text != 0 {
            fill(output, encoding::ciphertext_to_text(&result).as_bytes());
        } else {
            fill(output, &result);
        }
        Ok(())
    })
}

/// Decrypt a binary or text ciphertext.
#[no_mangle]
pub unsafe extern "C" fn pqc_decrypt(
    ciphertext: *const u8,
    ciphertext_len: usize,
    private_key: *const c_char,
    context: *const u8,
    context_len: usize,
    plaintext: *mut PqcBuffer,
) -> i32 {
    guard(|| {
        let output = out(plaintext, "plaintext")?;
        let result = pqckit_core::Zeroizing::new(api::decrypt(
            slice(ciphertext, ciphertext_len, "ciphertext")?,
            string(private_key, "private_key")?,
            slice(context, context_len, "context")?,
        )?);
        fill(output, &result);
        Ok(())
    })
}

/// Encrypt a file with bounded memory.
#[no_mangle]
pub unsafe extern "C" fn pqc_encrypt_file(
    source: *const c_char,
    destination: *const c_char,
    public_key: *const c_char,
    context: *const u8,
    context_len: usize,
) -> i32 {
    guard(|| {
        let key = pqckit_core::PublicKey::from_text(string(public_key, "public_key")?)?;
        pqckit_core::io::encrypt_file(
            string(source, "source")?,
            string(destination, "destination")?,
            &key,
            slice(context, context_len, "context")?,
        )?;
        Ok(())
    })
}

/// Decrypt a file. The destination is only created if the whole file authenticates.
#[no_mangle]
pub unsafe extern "C" fn pqc_decrypt_file(
    source: *const c_char,
    destination: *const c_char,
    private_key: *const c_char,
    context: *const u8,
    context_len: usize,
) -> i32 {
    guard(|| {
        let key = pqckit_core::PrivateKey::from_text(string(private_key, "private_key")?)?;
        pqckit_core::io::decrypt_file(
            string(source, "source")?,
            string(destination, "destination")?,
            &key,
            slice(context, context_len, "context")?,
        )?;
        Ok(())
    })
}

/// Sign a message. Writes the raw signature.
#[no_mangle]
pub unsafe extern "C" fn pqc_sign(
    message: *const u8,
    message_len: usize,
    private_key: *const c_char,
    context: *const u8,
    context_len: usize,
    signature: *mut PqcBuffer,
) -> i32 {
    guard(|| {
        let output = out(signature, "signature")?;
        let result = api::sign(
            slice(message, message_len, "message")?,
            string(private_key, "private_key")?,
            slice(context, context_len, "context")?,
        )?;
        fill(output, &result);
        Ok(())
    })
}

/// Verify a raw signature. Sets `*valid` to 1 or 0. Returns an error only for unusable keys or
/// arguments.
#[no_mangle]
pub unsafe extern "C" fn pqc_verify(
    message: *const u8,
    message_len: usize,
    signature: *const u8,
    signature_len: usize,
    public_key: *const c_char,
    context: *const u8,
    context_len: usize,
    valid: *mut i32,
) -> i32 {
    guard(|| {
        let valid = valid.as_mut().ok_or_else(|| null_pointer("valid"))?;
        *valid = 0;
        let ok = api::verify(
            slice(message, message_len, "message")?,
            slice(signature, signature_len, "signature")?,
            string(public_key, "public_key")?,
            slice(context, context_len, "context")?,
        )?;
        *valid = i32::from(ok);
        Ok(())
    })
}

/// Establish a shared secret with the owner of `public_key`.
#[no_mangle]
pub unsafe extern "C" fn pqc_encapsulate(
    public_key: *const c_char,
    shared_secret: *mut PqcBuffer,
    ciphertext: *mut PqcBuffer,
) -> i32 {
    guard(|| {
        let (secret_out, ciphertext_out) = (
            out(shared_secret, "shared_secret")?,
            out(ciphertext, "ciphertext")?,
        );
        let (secret, kem_ciphertext) = api::encapsulate(string(public_key, "public_key")?)?;
        fill(secret_out, &secret);
        fill(ciphertext_out, &kem_ciphertext);
        Ok(())
    })
}

/// Recover a shared secret from a KEM ciphertext.
#[no_mangle]
pub unsafe extern "C" fn pqc_decapsulate(
    ciphertext: *const u8,
    ciphertext_len: usize,
    private_key: *const c_char,
    shared_secret: *mut PqcBuffer,
) -> i32 {
    guard(|| {
        let output = out(shared_secret, "shared_secret")?;
        let secret = api::decapsulate(
            slice(ciphertext, ciphertext_len, "ciphertext")?,
            string(private_key, "private_key")?,
        )?;
        fill(output, &secret);
        Ok(())
    })
}

/// Derive key material with HKDF-SHA256.
#[no_mangle]
pub unsafe extern "C" fn pqc_derive_key(
    secret: *const u8,
    secret_len: usize,
    salt: *const u8,
    salt_len: usize,
    info: *const u8,
    info_len: usize,
    length: usize,
    key: *mut PqcBuffer,
) -> i32 {
    guard(|| {
        let output = out(key, "key")?;
        let derived = pqckit_core::derive_key(
            slice(secret, secret_len, "secret")?,
            slice(salt, salt_len, "salt")?,
            slice(info, info_len, "info")?,
            length,
        )?;
        fill(output, &derived);
        Ok(())
    })
}

/// AES-256-GCM encryption under a 32-byte key.
#[no_mangle]
pub unsafe extern "C" fn pqc_symmetric_encrypt(
    data: *const u8,
    data_len: usize,
    key: *const u8,
    key_len: usize,
    aad: *const u8,
    aad_len: usize,
    ciphertext: *mut PqcBuffer,
) -> i32 {
    guard(|| {
        let output = out(ciphertext, "ciphertext")?;
        let result = pqckit_core::symmetric_encrypt(
            slice(data, data_len, "data")?,
            slice(key, key_len, "key")?,
            slice(aad, aad_len, "aad")?,
        )?;
        fill(output, &result);
        Ok(())
    })
}

/// Decrypt the output of `pqc_symmetric_encrypt`.
#[no_mangle]
pub unsafe extern "C" fn pqc_symmetric_decrypt(
    ciphertext: *const u8,
    ciphertext_len: usize,
    key: *const u8,
    key_len: usize,
    aad: *const u8,
    aad_len: usize,
    plaintext: *mut PqcBuffer,
) -> i32 {
    guard(|| {
        let output = out(plaintext, "plaintext")?;
        let result = pqckit_core::Zeroizing::new(pqckit_core::symmetric_decrypt(
            slice(ciphertext, ciphertext_len, "ciphertext")?,
            slice(key, key_len, "key")?,
            slice(aad, aad_len, "aad")?,
        )?);
        fill(output, &result);
        Ok(())
    })
}

/// Recompute the public key of a private key.
#[no_mangle]
pub unsafe extern "C" fn pqc_public_key_from_private(
    private_key: *const c_char,
    public_key: *mut PqcBuffer,
) -> i32 {
    guard(|| {
        let output = out(public_key, "public_key")?;
        fill(
            output,
            api::public_key_from_private(string(private_key, "private_key")?)?.as_bytes(),
        );
        Ok(())
    })
}

/// Describe a key as `"<type> <algorithm> <usage> <fingerprint>"`, for example
/// `"public ML-KEM-768 encryption 3f2a..."`.
#[no_mangle]
pub unsafe extern "C" fn pqc_key_info(key: *const c_char, info: *mut PqcBuffer) -> i32 {
    guard(|| {
        let output = out(info, "info")?;
        let i = api::key_info(string(key, "key")?)?;
        fill(
            output,
            format!("{} {} {} {}", i.kind, i.algorithm, i.usage, i.fingerprint).as_bytes(),
        );
        Ok(())
    })
}

/// Export a key as `"bytes"` (versioned binary) or `"raw"` (standard encoding).
#[no_mangle]
pub unsafe extern "C" fn pqc_export_key(
    key: *const c_char,
    format: *const c_char,
    exported: *mut PqcBuffer,
) -> i32 {
    guard(|| {
        let output = out(exported, "exported")?;
        let bytes = api::export_key(string(key, "key")?, string(format, "format")?)?;
        fill(output, &bytes);
        Ok(())
    })
}

/// Import a key from `"text"`, `"bytes"` or `"raw"`. `kind` (`"public"`/`"private"`) and
/// `algorithm` are required for `"raw"` and may be NULL otherwise. Writes the text form.
#[no_mangle]
pub unsafe extern "C" fn pqc_import_key(
    data: *const u8,
    data_len: usize,
    format: *const c_char,
    kind: *const c_char,
    algorithm: *const c_char,
    key: *mut PqcBuffer,
) -> i32 {
    guard(|| {
        let output = out(key, "key")?;
        let text = api::import_key(
            slice(data, data_len, "data")?,
            string(format, "format")?,
            optional_string(kind, "kind")?,
            optional_string(algorithm, "algorithm")?,
        )?;
        fill(output, text.as_bytes());
        Ok(())
    })
}

/// Fill `buffer` with `len` cryptographically secure random bytes.
#[no_mangle]
pub unsafe extern "C" fn pqc_random_bytes(buffer: *mut u8, len: usize) -> i32 {
    guard(|| {
        if len == 0 {
            return Ok(());
        }
        if buffer.is_null() {
            return Err(null_pointer("buffer"));
        }
        let random = pqckit_core::random_bytes(len)?;
        std::slice::from_raw_parts_mut(buffer, len).copy_from_slice(&random);
        Ok(())
    })
}

/// Encode bytes as unpadded base64url text (for signatures).
#[no_mangle]
pub unsafe extern "C" fn pqc_base64url_encode(
    data: *const u8,
    data_len: usize,
    text: *mut PqcBuffer,
) -> i32 {
    guard(|| {
        let output = out(text, "text")?;
        fill(
            output,
            encoding::base64url_encode(slice(data, data_len, "data")?).as_bytes(),
        );
        Ok(())
    })
}

/// Decode unpadded base64url text.
#[no_mangle]
pub unsafe extern "C" fn pqc_base64url_decode(text: *const c_char, data: *mut PqcBuffer) -> i32 {
    guard(|| {
        let output = out(data, "data")?;
        fill(output, &encoding::base64url_decode(string(text, "text")?)?);
        Ok(())
    })
}
