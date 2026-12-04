//! Tauri commands backed by the pqckit Rust crate. The private keys stay in the Rust process;
//! the webview only ever sees public keys, ciphertexts, and signatures.

use pqckit::{encoding, KeyPair, PrivateKey, PQC};
use std::fs;
use std::path::Path;
use tauri::{Manager, State};

const MESSAGE_CONTEXT: &[u8] = b"example/tauri/messages";

struct DeviceKeys {
    encryption: PrivateKey,
    signing: PrivateKey,
}

/// Errors cross the IPC boundary as the stable pqckit code (for example `DECRYPTION_FAILED`).
fn code(error: pqckit::Error) -> String {
    error.code().to_string()
}

/// Loads a private key from the app data directory, creating it on first run.
///
/// A file readable only by the current user is fine for an example. In production, prefer the
/// OS keychain (for example the `keyring` crate or a Tauri secure-storage plugin).
fn load_or_create(
    path: &Path,
    generate: fn() -> pqckit::Result<KeyPair>,
) -> Result<PrivateKey, String> {
    if let Ok(text) = fs::read_to_string(path) {
        return PQC::import_private_key(text.trim()).map_err(code);
    }
    let keys = generate().map_err(code)?;
    fs::create_dir_all(path.parent().expect("key path has a parent")).map_err(|e| e.to_string())?;
    fs::write(path, keys.private_key.to_text().as_bytes()).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    }
    Ok(keys.private_key)
}

#[tauri::command]
fn public_keys(keys: State<DeviceKeys>) -> Result<(String, String), String> {
    Ok((
        keys.encryption.public_key().map_err(code)?.to_text(),
        keys.signing.public_key().map_err(code)?.to_text(),
    ))
}

#[tauri::command]
fn decrypt_message(ciphertext: String, keys: State<DeviceKeys>) -> Result<String, String> {
    let binary = encoding::ciphertext_from_text(&ciphertext).map_err(code)?;
    let plaintext = pqckit::decrypt(&binary, &keys.encryption, MESSAGE_CONTEXT).map_err(code)?;
    String::from_utf8(plaintext).map_err(|_| "INVALID_INPUT".to_string())
}

#[tauri::command]
fn sign_message(message: String, keys: State<DeviceKeys>) -> Result<String, String> {
    PQC::sign(message, &keys.signing).map_err(code)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let dir = app.path().app_data_dir()?.join("pqckit");
            let keys = DeviceKeys {
                encryption: load_or_create(&dir.join("encryption.key"), PQC::generate_key_pair)?,
                signing: load_or_create(&dir.join("signing.key"), PQC::generate_signing_key_pair)?,
            };
            app.manage(keys);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            public_keys,
            decrypt_message,
            sign_message
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

#[cfg(test)]
mod tests {
    use super::*;
    use tauri::ipc::{CallbackFn, InvokeBody};
    use tauri::test::{get_ipc_response, mock_builder, mock_context, noop_assets, INVOKE_KEY};
    use tauri::webview::InvokeRequest;

    fn call(
        webview: &tauri::WebviewWindow<tauri::test::MockRuntime>,
        cmd: &str,
        body: serde_json::Value,
    ) -> Result<serde_json::Value, serde_json::Value> {
        get_ipc_response(
            webview,
            InvokeRequest {
                cmd: cmd.into(),
                callback: CallbackFn(0),
                error: CallbackFn(1),
                url: "tauri://localhost".parse().unwrap(),
                body: InvokeBody::Json(body),
                headers: Default::default(),
                invoke_key: INVOKE_KEY.to_string(),
            },
        )
        .map(|r| r.deserialize::<serde_json::Value>().unwrap())
    }

    #[test]
    fn commands_round_trip_with_the_webview_formats() {
        let app = mock_builder()
            .manage(DeviceKeys {
                encryption: PQC::generate_key_pair().unwrap().private_key,
                signing: PQC::generate_signing_key_pair().unwrap().private_key,
            })
            .invoke_handler(tauri::generate_handler![
                public_keys,
                decrypt_message,
                sign_message
            ])
            .build(mock_context(noop_assets()))
            .unwrap();
        let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
            .build()
            .unwrap();

        let keys = call(&webview, "public_keys", serde_json::json!({})).unwrap();
        let encryption_key = PQC::import_public_key(keys[0].as_str().unwrap()).unwrap();
        let signing_key = PQC::import_public_key(keys[1].as_str().unwrap()).unwrap();

        let sealed = pqckit::encrypt(b"hello", &encryption_key, MESSAGE_CONTEXT).unwrap();
        let ciphertext = encoding::ciphertext_to_text(&sealed);
        let decrypted = call(
            &webview,
            "decrypt_message",
            serde_json::json!({ "ciphertext": ciphertext }),
        )
        .unwrap();
        assert_eq!(decrypted, "hello");

        let signature = call(
            &webview,
            "sign_message",
            serde_json::json!({ "message": "hello" }),
        )
        .unwrap();
        assert!(PQC::verify("hello", signature.as_str().unwrap(), &signing_key).unwrap());

        let wrong = PQC::encrypt("hello", &encryption_key).unwrap();
        let error = call(
            &webview,
            "decrypt_message",
            serde_json::json!({ "ciphertext": wrong }),
        )
        .unwrap_err();
        assert_eq!(error, "DECRYPTION_FAILED");
    }
}
