# Tauri 2 example (desktop and mobile)

pqckit on both sides of a Tauri app:

- **Webview** (`src/main.ts`): the JavaScript package (WebAssembly) encrypts and verifies.
- **Rust** (`src-tauri/src/lib.rs`): the `pqckit` crate holds the private keys, decrypts, and signs. Keys never enter the webview.

Both sides use the same formats, so a ciphertext made in the webview decrypts in Rust and the reverse.

```sh
npm install
npm run tauri dev          # desktop
npm run tauri android dev  # after `npm run tauri android init`
npm run tauri ios dev      # after `npm run tauri ios init` (macOS)
```

`package.json` and `src-tauri/Cargo.toml` point at the local packages; in your app use `npm install @pqckit/core` and `pqckit = "0.1"`. Linux needs the [Tauri system dependencies](https://tauri.app/start/prerequisites/).

Notes:

- The content security policy in `tauri.conf.json` includes `'wasm-unsafe-eval'`, which WebAssembly needs. Without it the webview refuses to start the pqckit module and calls fail with `UNSUPPORTED_ENVIRONMENT`.
- If all crypto can live in Rust, you can skip the JavaScript package entirely and call commands only.
- Store private keys in the OS keychain in production. The example writes them to the app data directory with owner-only permissions to stay dependency-free.
