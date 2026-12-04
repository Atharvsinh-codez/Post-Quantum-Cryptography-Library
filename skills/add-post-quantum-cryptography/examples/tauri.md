# Tauri 2 (desktop and mobile)

Keep private keys in the Rust process and expose commands; the webview only sees public keys, ciphertexts, and signatures. Based on `examples/tauri` in the pqckit repository (its commands are tested in CI with `tauri::test`).

## `src-tauri/Cargo.toml`

```toml
[dependencies]
pqckit = "0.1"   # before the first release: { git = "https://github.com/Atharvsinh-codez/post-quantum-cryptography-kit" }
```

## `src-tauri/src/lib.rs`

```rust
use pqckit::{encoding, KeyPair, PrivateKey, PQC};
use std::{fs, path::Path};
use tauri::{Manager, State};

const MESSAGE_CONTEXT: &[u8] = b"myapp/messages/v1";

struct DeviceKeys {
    encryption: PrivateKey,
    signing: PrivateKey,
}

/// Errors cross IPC as the stable pqckit code, for example "DECRYPTION_FAILED".
fn code(error: pqckit::Error) -> String {
    error.code().to_string()
}

/// Example storage: a 0600 file in the app data directory. Prefer the OS keychain in production
/// (for example the `keyring` crate).
fn load_or_create(path: &Path, generate: fn() -> pqckit::Result<KeyPair>) -> Result<PrivateKey, String> {
    if let Ok(text) = fs::read_to_string(path) {
        return PQC::import_private_key(text.trim()).map_err(code);
    }
    let keys = generate().map_err(code)?;
    fs::create_dir_all(path.parent().unwrap()).map_err(|e| e.to_string())?;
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
            app.manage(DeviceKeys {
                encryption: load_or_create(&dir.join("encryption.key"), PQC::generate_key_pair)?,
                signing: load_or_create(&dir.join("signing.key"), PQC::generate_signing_key_pair)?,
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![public_keys, decrypt_message, sign_message])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
```

## Webview (`src/main.ts`)

```ts
import { invoke } from "@tauri-apps/api/core";
import { PQC } from "@pqckit/core";

const context = "myapp/messages/v1";
const [encryptionKey, signingKey] = await invoke<[string, string]>("public_keys");
const ciphertext = await PQC.encrypt("hello", encryptionKey, { context });
const decrypted = await invoke<string>("decrypt_message", { ciphertext });
const signature = await invoke<string>("sign_message", { message: decrypted });
console.log(await PQC.verify(decrypted, signature, signingKey)); // true
```

## `tauri.conf.json` CSP

```json
{ "app": { "security": { "csp": "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'" } } }
```

Without `'wasm-unsafe-eval'` the webview cannot compile pqckit's WebAssembly (`UNSUPPORTED_ENVIRONMENT`). If you only use pqckit on the Rust side, the webview does not need the npm package or the CSP change.

## Notes

- The same Rust code builds for Tauri's iOS and Android targets; only the desktop target is tested in the pqckit repository.
- Merge these commands with the app's existing `generate_handler!` list instead of replacing it.
- Write a command test with `tauri::test::mock_builder()` that round-trips a webview-format ciphertext (see `examples/tauri/src-tauri/src/lib.rs`).
