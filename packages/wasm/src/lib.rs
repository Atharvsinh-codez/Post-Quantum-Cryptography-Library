//! WebAssembly bindings. A thin layer over `pqckit_core::bindings`; the ergonomic JavaScript
//! API lives in `packages/javascript`.

use js_sys::{Array, Object, Reflect, Uint8Array};
use pqckit_core::bindings as api;
use pqckit_core::{encoding, Error};
use wasm_bindgen::prelude::*;

/// Convert a core error into a JavaScript `Error` carrying a stable `code` property.
fn js_error(error: Error) -> JsValue {
    let js = js_sys::Error::new(&error.to_string());
    let _ = Reflect::set(&js, &"code".into(), &error.code().into());
    js.into()
}

type JsResult<T> = Result<T, JsValue>;

fn set(object: &Object, key: &str, value: impl Into<JsValue>) {
    let _ = Reflect::set(object, &key.into(), &value.into());
}

fn key_pair_object(pair: api::TextKeyPair) -> Object {
    let object = Object::new();
    set(&object, "publicKey", pair.0.as_str());
    set(&object, "privateKey", pair.1.as_str());
    object
}

#[wasm_bindgen(js_name = generateKeyPair)]
pub fn generate_key_pair(algorithm: &str) -> JsResult<Object> {
    api::generate_key_pair(algorithm)
        .map(key_pair_object)
        .map_err(js_error)
}

#[wasm_bindgen(js_name = generateSigningKeyPair)]
pub fn generate_signing_key_pair(algorithm: &str) -> JsResult<Object> {
    api::generate_signing_key_pair(algorithm)
        .map(key_pair_object)
        .map_err(js_error)
}

#[wasm_bindgen]
pub fn encrypt(data: &[u8], public_key: &str, context: &[u8]) -> JsResult<Vec<u8>> {
    api::encrypt(data, public_key, context).map_err(js_error)
}

#[wasm_bindgen(js_name = encryptToText)]
pub fn encrypt_to_text(data: &[u8], public_key: &str, context: &[u8]) -> JsResult<String> {
    api::encrypt(data, public_key, context)
        .map(|c| encoding::ciphertext_to_text(&c))
        .map_err(js_error)
}

#[wasm_bindgen]
pub fn decrypt(ciphertext: &[u8], private_key: &str, context: &[u8]) -> JsResult<Vec<u8>> {
    api::decrypt(ciphertext, private_key, context).map_err(js_error)
}

#[wasm_bindgen]
pub fn sign(message: &[u8], private_key: &str, context: &[u8]) -> JsResult<Vec<u8>> {
    api::sign(message, private_key, context).map_err(js_error)
}

#[wasm_bindgen]
pub fn verify(
    message: &[u8],
    signature: &[u8],
    public_key: &str,
    context: &[u8],
) -> JsResult<bool> {
    api::verify(message, signature, public_key, context).map_err(js_error)
}

#[wasm_bindgen]
pub fn encapsulate(public_key: &str) -> JsResult<Object> {
    let (secret, ciphertext) = api::encapsulate(public_key).map_err(js_error)?;
    let object = Object::new();
    set(&object, "sharedSecret", Uint8Array::from(secret.as_slice()));
    set(
        &object,
        "ciphertext",
        Uint8Array::from(ciphertext.as_slice()),
    );
    Ok(object)
}

#[wasm_bindgen]
pub fn decapsulate(ciphertext: &[u8], private_key: &str) -> JsResult<Vec<u8>> {
    api::decapsulate(ciphertext, private_key)
        .map(|s| s.to_vec())
        .map_err(js_error)
}

#[wasm_bindgen(js_name = publicKeyFromPrivate)]
pub fn public_key_from_private(private_key: &str) -> JsResult<String> {
    api::public_key_from_private(private_key).map_err(js_error)
}

#[wasm_bindgen(js_name = keyInfo)]
pub fn key_info(key: &str) -> JsResult<Object> {
    let info = api::key_info(key).map_err(js_error)?;
    let object = Object::new();
    set(&object, "type", info.kind);
    set(&object, "algorithm", info.algorithm);
    set(&object, "usage", info.usage);
    set(&object, "fingerprint", info.fingerprint);
    Ok(object)
}

#[wasm_bindgen(js_name = exportKey)]
pub fn export_key(key: &str, format: &str) -> JsResult<Vec<u8>> {
    api::export_key(key, format)
        .map(|k| k.to_vec())
        .map_err(js_error)
}

#[wasm_bindgen(js_name = importKey)]
pub fn import_key(data: &[u8], format: &str, kind: &str, algorithm: &str) -> JsResult<String> {
    api::import_key(data, format, kind, algorithm)
        .map(|k| k.to_string())
        .map_err(js_error)
}

#[wasm_bindgen(js_name = deriveKey)]
pub fn derive_key(secret: &[u8], salt: &[u8], info: &[u8], length: usize) -> JsResult<Vec<u8>> {
    pqckit_core::derive_key(secret, salt, info, length)
        .map(|k| k.to_vec())
        .map_err(js_error)
}

#[wasm_bindgen(js_name = symmetricEncrypt)]
pub fn symmetric_encrypt(data: &[u8], key: &[u8], aad: &[u8]) -> JsResult<Vec<u8>> {
    pqckit_core::symmetric_encrypt(data, key, aad).map_err(js_error)
}

#[wasm_bindgen(js_name = symmetricDecrypt)]
pub fn symmetric_decrypt(ciphertext: &[u8], key: &[u8], aad: &[u8]) -> JsResult<Vec<u8>> {
    pqckit_core::symmetric_decrypt(ciphertext, key, aad).map_err(js_error)
}

#[wasm_bindgen(js_name = randomBytes)]
pub fn random_bytes(length: usize) -> JsResult<Vec<u8>> {
    pqckit_core::random_bytes(length).map_err(js_error)
}

#[wasm_bindgen(js_name = base64UrlEncode)]
pub fn base64url_encode(data: &[u8]) -> String {
    encoding::base64url_encode(data)
}

#[wasm_bindgen(js_name = base64UrlDecode)]
pub fn base64url_decode(text: &str) -> JsResult<Vec<u8>> {
    encoding::base64url_decode(text).map_err(js_error)
}

#[wasm_bindgen]
pub fn algorithms() -> Array {
    api::algorithms()
        .into_iter()
        .map(|a| {
            let object = Object::new();
            set(&object, "name", a.name);
            set(&object, "usage", a.usage);
            set(&object, "standard", a.standard);
            set(&object, "securityCategory", a.security_category);
            set(&object, "isDefault", a.is_default);
            set(&object, "isHybrid", a.is_hybrid);
            set(&object, "publicKeyBytes", a.public_key_len as u32);
            set(&object, "privateKeyBytes", a.private_key_len as u32);
            let output = if a.usage == "signing" {
                "signatureBytes"
            } else {
                "ciphertextBytes"
            };
            set(&object, output, a.output_len as u32);
            JsValue::from(object)
        })
        .collect()
}

#[wasm_bindgen]
pub fn version() -> String {
    pqckit_core::VERSION.to_owned()
}

/// Streaming encryption with bounded memory.
#[wasm_bindgen]
pub struct Encryptor(pqckit_core::Encryptor);

#[wasm_bindgen]
impl Encryptor {
    #[wasm_bindgen(constructor)]
    pub fn new(public_key: &str, context: &[u8]) -> JsResult<Encryptor> {
        api::encryptor(public_key, context)
            .map(Encryptor)
            .map_err(js_error)
    }

    pub fn update(&mut self, data: &[u8]) -> JsResult<Vec<u8>> {
        self.0.update(data).map_err(js_error)
    }

    pub fn finish(&mut self) -> JsResult<Vec<u8>> {
        self.0.finish().map_err(js_error)
    }
}

/// Streaming decryption with bounded memory.
#[wasm_bindgen]
pub struct Decryptor(pqckit_core::Decryptor);

#[wasm_bindgen]
impl Decryptor {
    #[wasm_bindgen(constructor)]
    pub fn new(private_key: &str, context: &[u8]) -> JsResult<Decryptor> {
        api::decryptor(private_key, context)
            .map(Decryptor)
            .map_err(js_error)
    }

    pub fn update(&mut self, data: &[u8]) -> JsResult<Vec<u8>> {
        self.0.update(data).map_err(js_error)
    }

    pub fn finish(&mut self) -> JsResult<Vec<u8>> {
        self.0.finish().map_err(js_error)
    }
}
