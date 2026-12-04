//! JNI exports for Android and the JVM. The Kotlin API is `io.github.pqckit.PQC`; these functions
//! back `io.github.pqckit.PQCNative`. Errors are thrown as `io.github.pqckit.PQCException`.

use jni::objects::{JByteArray, JObject, JObjectArray, JString, JThrowable, JValue};
use jni::sys::{jboolean, jbyteArray, jlong, jobjectArray, jstring, JNI_FALSE, JNI_TRUE};
use jni::JNIEnv;
use pqckit_core::bindings as api;
use pqckit_core::{encoding, Error, Zeroizing};
use std::ptr;

enum Failure {
    Pqc(Error),
    Jni(jni::errors::Error),
}

impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        Failure::Pqc(e)
    }
}

impl From<jni::errors::Error> for Failure {
    fn from(e: jni::errors::Error) -> Self {
        Failure::Jni(e)
    }
}

type R<T> = Result<T, Failure>;

fn throw(env: &mut JNIEnv, code: &str, message: &str) {
    let result = (|| -> jni::errors::Result<()> {
        let class = env.find_class("io/github/pqckit/PQCException")?;
        let code = env.new_string(code)?;
        let message = env.new_string(message)?;
        let exception = env.new_object(
            class,
            "(Ljava/lang/String;Ljava/lang/String;)V",
            &[JValue::Object(&code), JValue::Object(&message)],
        )?;
        env.throw(JThrowable::from(exception))
    })();
    if result.is_err() && !env.exception_check().unwrap_or(true) {
        let _ = env.throw_new("java/lang/IllegalStateException", message);
    }
}

/// Run `body`; on failure, throw and return `fallback`.
fn run<T>(env: &mut JNIEnv, fallback: T, body: impl FnOnce(&mut JNIEnv) -> R<T>) -> T {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| body(env)));
    match outcome {
        Ok(Ok(value)) => value,
        Ok(Err(Failure::Pqc(error))) => {
            throw(env, error.code(), &error.to_string());
            fallback
        }
        Ok(Err(Failure::Jni(error))) => {
            if !env.exception_check().unwrap_or(true) {
                throw(
                    env,
                    "INVALID_INPUT",
                    &format!("invalid argument passed from Java: {error}"),
                );
            }
            fallback
        }
        Err(_) => {
            throw(env, "INTERNAL_ERROR", "internal error");
            fallback
        }
    }
}

fn bytes(env: &JNIEnv, array: &JByteArray) -> R<Vec<u8>> {
    if array.is_null() {
        return Ok(Vec::new());
    }
    Ok(env.convert_byte_array(array)?)
}

fn string(env: &mut JNIEnv, text: &JString) -> R<String> {
    if text.is_null() {
        return Ok(String::new());
    }
    Ok(env.get_string(text)?.into())
}

fn byte_array(env: &JNIEnv, data: &[u8]) -> R<jbyteArray> {
    Ok(env.byte_array_from_slice(data)?.into_raw())
}

fn java_string(env: &JNIEnv, text: &str) -> R<jstring> {
    Ok(env.new_string(text)?.into_raw())
}

fn string_array(env: &mut JNIEnv, items: &[&str]) -> R<jobjectArray> {
    let array = env.new_object_array(items.len() as i32, "java/lang/String", JObject::null())?;
    for (i, item) in items.iter().enumerate() {
        let value = env.new_string(item)?;
        env.set_object_array_element(&array, i as i32, value)?;
    }
    Ok(array.into_raw())
}

fn bytes_array(env: &mut JNIEnv, items: &[&[u8]]) -> R<jobjectArray> {
    let array = env.new_object_array(items.len() as i32, "[B", JObject::null())?;
    for (i, item) in items.iter().enumerate() {
        let value = env.byte_array_from_slice(item)?;
        env.set_object_array_element(&array, i as i32, value)?;
    }
    Ok(array.into_raw())
}

macro_rules! jni_fn {
    ($name:ident ( $($arg:ident : $ty:ty),* $(,)? ) -> $ret:ty, $fallback:expr, |$env:ident| $body:block) => {
        #[no_mangle]
        pub extern "system" fn $name<'l>(mut env: JNIEnv<'l>, _this: JObject<'l>, $($arg: $ty),*) -> $ret {
            run(&mut env, $fallback, |$env| $body)
        }
    };
}

jni_fn!(
    Java_io_github_pqckit_PQCNative_generateKeyPair(algorithm: JString<'l>) -> jobjectArray,
    ptr::null_mut(),
    |env| {
        let (public, private) = api::generate_key_pair(&string(env, &algorithm)?)?;
        string_array(env, &[&public, &private])
    }
);

jni_fn!(
    Java_io_github_pqckit_PQCNative_generateSigningKeyPair(algorithm: JString<'l>) -> jobjectArray,
    ptr::null_mut(),
    |env| {
        let (public, private) = api::generate_signing_key_pair(&string(env, &algorithm)?)?;
        string_array(env, &[&public, &private])
    }
);

jni_fn!(
    Java_io_github_pqckit_PQCNative_encrypt(
        data: JByteArray<'l>,
        key: JString<'l>,
        context: JByteArray<'l>,
    ) -> jbyteArray,
    ptr::null_mut(),
    |env| {
        let data = Zeroizing::new(bytes(env, &data)?);
        let out = api::encrypt(&data, &string(env, &key)?, &bytes(env, &context)?)?;
        byte_array(env, &out)
    }
);

jni_fn!(
    Java_io_github_pqckit_PQCNative_encryptToText(
        data: JByteArray<'l>,
        key: JString<'l>,
        context: JByteArray<'l>,
    ) -> jstring,
    ptr::null_mut(),
    |env| {
        let data = Zeroizing::new(bytes(env, &data)?);
        let out = api::encrypt(&data, &string(env, &key)?, &bytes(env, &context)?)?;
        java_string(env, &encoding::ciphertext_to_text(&out))
    }
);

jni_fn!(
    Java_io_github_pqckit_PQCNative_decrypt(
        ciphertext: JByteArray<'l>,
        key: JString<'l>,
        context: JByteArray<'l>,
    ) -> jbyteArray,
    ptr::null_mut(),
    |env| {
        let key = Zeroizing::new(string(env, &key)?);
        let out = Zeroizing::new(api::decrypt(
            &bytes(env, &ciphertext)?,
            &key,
            &bytes(env, &context)?,
        )?);
        byte_array(env, &out)
    }
);

jni_fn!(
    Java_io_github_pqckit_PQCNative_encryptFile(
        source: JString<'l>,
        destination: JString<'l>,
        key: JString<'l>,
        context: JByteArray<'l>,
    ) -> jlong,
    0,
    |env| {
        let key = pqckit_core::PublicKey::from_text(&string(env, &key)?)?;
        let (source, destination) = (string(env, &source)?, string(env, &destination)?);
        Ok(
            pqckit_core::io::encrypt_file(source, destination, &key, &bytes(env, &context)?)?
                as jlong,
        )
    }
);

jni_fn!(
    Java_io_github_pqckit_PQCNative_decryptFile(
        source: JString<'l>,
        destination: JString<'l>,
        key: JString<'l>,
        context: JByteArray<'l>,
    ) -> jlong,
    0,
    |env| {
        let key = pqckit_core::PrivateKey::from_text(&string(env, &key)?)?;
        let (source, destination) = (string(env, &source)?, string(env, &destination)?);
        Ok(
            pqckit_core::io::decrypt_file(source, destination, &key, &bytes(env, &context)?)?
                as jlong,
        )
    }
);

jni_fn!(
    Java_io_github_pqckit_PQCNative_sign(
        message: JByteArray<'l>,
        key: JString<'l>,
        context: JByteArray<'l>,
    ) -> jbyteArray,
    ptr::null_mut(),
    |env| {
        let key = Zeroizing::new(string(env, &key)?);
        let out = api::sign(&bytes(env, &message)?, &key, &bytes(env, &context)?)?;
        byte_array(env, &out)
    }
);

jni_fn!(
    Java_io_github_pqckit_PQCNative_verify(
        message: JByteArray<'l>,
        signature: JByteArray<'l>,
        key: JString<'l>,
        context: JByteArray<'l>,
    ) -> jboolean,
    JNI_FALSE,
    |env| {
        let valid = api::verify(
            &bytes(env, &message)?,
            &bytes(env, &signature)?,
            &string(env, &key)?,
            &bytes(env, &context)?,
        )?;
        Ok(if valid { JNI_TRUE } else { JNI_FALSE })
    }
);

jni_fn!(
    Java_io_github_pqckit_PQCNative_encapsulate(key: JString<'l>) -> jobjectArray,
    ptr::null_mut(),
    |env| {
        let (secret, ciphertext) = api::encapsulate(&string(env, &key)?)?;
        bytes_array(env, &[&secret, &ciphertext])
    }
);

jni_fn!(
    Java_io_github_pqckit_PQCNative_decapsulate(
        ciphertext: JByteArray<'l>,
        key: JString<'l>,
    ) -> jbyteArray,
    ptr::null_mut(),
    |env| {
        let key = Zeroizing::new(string(env, &key)?);
        let secret = api::decapsulate(&bytes(env, &ciphertext)?, &key)?;
        byte_array(env, &secret)
    }
);

jni_fn!(
    Java_io_github_pqckit_PQCNative_deriveKey(
        secret: JByteArray<'l>,
        salt: JByteArray<'l>,
        info: JByteArray<'l>,
        length: i32,
    ) -> jbyteArray,
    ptr::null_mut(),
    |env| {
        let length = usize::try_from(length)
            .map_err(|_| Error::InvalidInput("length must not be negative"))?;
        let secret = Zeroizing::new(bytes(env, &secret)?);
        let key =
            pqckit_core::derive_key(&secret, &bytes(env, &salt)?, &bytes(env, &info)?, length)?;
        byte_array(env, &key)
    }
);

jni_fn!(
    Java_io_github_pqckit_PQCNative_symmetricEncrypt(
        data: JByteArray<'l>,
        key: JByteArray<'l>,
        aad: JByteArray<'l>,
    ) -> jbyteArray,
    ptr::null_mut(),
    |env| {
        let key = Zeroizing::new(bytes(env, &key)?);
        let out = pqckit_core::symmetric_encrypt(&bytes(env, &data)?, &key, &bytes(env, &aad)?)?;
        byte_array(env, &out)
    }
);

jni_fn!(
    Java_io_github_pqckit_PQCNative_symmetricDecrypt(
        ciphertext: JByteArray<'l>,
        key: JByteArray<'l>,
        aad: JByteArray<'l>,
    ) -> jbyteArray,
    ptr::null_mut(),
    |env| {
        let key = Zeroizing::new(bytes(env, &key)?);
        let out = Zeroizing::new(pqckit_core::symmetric_decrypt(
            &bytes(env, &ciphertext)?,
            &key,
            &bytes(env, &aad)?,
        )?);
        byte_array(env, &out)
    }
);

jni_fn!(
    Java_io_github_pqckit_PQCNative_publicKeyFromPrivate(key: JString<'l>) -> jstring,
    ptr::null_mut(),
    |env| {
        let key = Zeroizing::new(string(env, &key)?);
        java_string(env, &api::public_key_from_private(&key)?)
    }
);

jni_fn!(
    Java_io_github_pqckit_PQCNative_keyInfo(key: JString<'l>) -> jobjectArray,
    ptr::null_mut(),
    |env| {
        let key = Zeroizing::new(string(env, &key)?);
        let info = api::key_info(&key)?;
        string_array(
            env,
            &[info.kind, info.algorithm, info.usage, &info.fingerprint],
        )
    }
);

jni_fn!(
    Java_io_github_pqckit_PQCNative_exportKey(key: JString<'l>, format: JString<'l>) -> jbyteArray,
    ptr::null_mut(),
    |env| {
        let key = Zeroizing::new(string(env, &key)?);
        let out = api::export_key(&key, &string(env, &format)?)?;
        byte_array(env, &out)
    }
);

jni_fn!(
    Java_io_github_pqckit_PQCNative_importKey(
        data: JByteArray<'l>,
        format: JString<'l>,
        kind: JString<'l>,
        algorithm: JString<'l>,
    ) -> jstring,
    ptr::null_mut(),
    |env| {
        let data = Zeroizing::new(bytes(env, &data)?);
        let text = api::import_key(
            &data,
            &string(env, &format)?,
            &string(env, &kind)?,
            &string(env, &algorithm)?,
        )?;
        java_string(env, &text)
    }
);

jni_fn!(
    Java_io_github_pqckit_PQCNative_randomBytes(length: i32) -> jbyteArray,
    ptr::null_mut(),
    |env| {
        let length = usize::try_from(length)
            .map_err(|_| Error::InvalidInput("length must not be negative"))?;
        byte_array(env, &pqckit_core::random_bytes(length)?)
    }
);

jni_fn!(
    Java_io_github_pqckit_PQCNative_base64UrlEncode(data: JByteArray<'l>) -> jstring,
    ptr::null_mut(),
    |env| {
        let data = bytes(env, &data)?;
        java_string(env, &encoding::base64url_encode(&data))
    }
);

jni_fn!(
    Java_io_github_pqckit_PQCNative_base64UrlDecode(text: JString<'l>) -> jbyteArray,
    ptr::null_mut(),
    |env| {
        let text = string(env, &text)?;
        byte_array(env, &encoding::base64url_decode(&text)?)
    }
);

jni_fn!(Java_io_github_pqckit_PQCNative_version() -> jstring, ptr::null_mut(), |env| {
    java_string(env, pqckit_core::VERSION)
});

#[allow(dead_code)]
fn _assert_types(_: JObjectArray) {}
