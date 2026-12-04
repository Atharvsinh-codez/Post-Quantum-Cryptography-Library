# Integration reference

Everything an agent needs to wire pqckit into a project. The full documentation is in the repository's `docs/` directory and in `llms-full.txt`.

## Install

JavaScript/TypeScript: `npm install @pqckit/core`. Python: `pip install pqckit` (or add `pqckit` to `requirements.txt` / `pyproject.toml`). Rust: check `cargo search pqckit`; until the crates are released, use the git dependency below. The source build steps are only needed for Rust, Swift, Kotlin, C, or for developing pqckit itself:

```sh
git clone https://github.com/Atharvsinh-codez/post-quantum-cryptography-kit pqckit
cd pqckit

# JavaScript / TypeScript: needs Rust, the wasm32 target, and wasm-bindgen-cli 0.2.130
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130 --locked
cd packages/javascript && npm ci && npm run build && npm pack
# in the app: npm install /path/to/pqckit/packages/javascript/pqckit-core-0.1.0.tgz

# Python: needs Rust
pip install maturin && pip install /path/to/pqckit/packages/python

# Rust (Cargo.toml)
# pqckit = { git = "https://github.com/Atharvsinh-codez/post-quantum-cryptography-kit" }

# CLI (key generation, encrypting files from scripts)
cargo install --path packages/rust
```

Swift: build `packages/swift/scripts/build-xcframework.sh` on a Mac, then add `packages/swift` as a local package in Xcode. Kotlin/Android: build JNI libraries with `cargo ndk ... build -p pqckit-ffi --release --features jni` into `src/main/jniLibs` and copy `PQC.kt` (keep the package `io.github.pqckit`). C and other languages: `cargo build -p pqckit-ffi --release` and include `packages/ffi/include/pqckit.h`.

When you vendor a tarball or path dependency, tell the user, and leave a note (for example in the README) to switch to the registry package after the first release.

## API

JavaScript methods are async and accept `string | ArrayBuffer | ArrayBufferView` for data. Python, Rust, Swift, and Kotlin are synchronous. Keys are strings: public `pqpk_...`, private `pqsk_...`. The key carries its algorithm, so operations never take an algorithm argument.

| JavaScript | Python | Purpose |
| --- | --- | --- |
| `generateKeyPair({ algorithm? })` → `{ publicKey, privateKey }` | `generate_key_pair(algorithm=None)` → `(public, private)` | Encryption keys. Default ML-KEM-768; also `ML-KEM-1024`, `X-Wing` |
| `generateSigningKeyPair({ algorithm? })` | `generate_signing_key_pair(algorithm=None)` | Signing keys. Default ML-DSA-65; also `ML-DSA-44/87`, `SLH-DSA-*` |
| `getPublicKey(privateKey)` | `get_public_key(private_key)` | Recompute the public key; store only the private key |
| `inspectKey(key)` → `{ type, algorithm, usage, fingerprint }` | `inspect_key(key)` → dict | Fingerprint (SHA-256 hex) for pinning |
| `encrypt(data, publicKey, { context? })` → `"pqct_..."` | `encrypt(data, public_key, context=None)` → str | Text ciphertext, safe for JSON and databases |
| `decrypt(ct, privateKey, { context? })` → string | `decrypt(ct, private_key, context=None)` → str | Fails with `INVALID_INPUT` if the plaintext is not UTF-8 |
| `encryptBytes` / `decryptBytes` | `encrypt_bytes` / `decrypt_bytes` | Binary ciphertext (about 25% smaller) |
| `encryptJSON(value, pk)` / `decryptJSON(ct, sk)` | `encrypt_json` / `decrypt_json` | Serialize + encrypt; validate the decrypted shape yourself |
| `encryptFile(src, dst, pk)` / `decryptFile` (Node only) | `encrypt_file` / `decrypt_file` | Streams with bounded memory; never leaves partial plaintext |
| `encryptStream(pk)` / `decryptStream(sk)` | | Web `TransformStream`s for large data in browsers |
| `sign(msg, sk, { context? })` → base64url | `sign(msg, private_key, context=None)` | ML-DSA / SLH-DSA, hedged (randomized) |
| `signBytes(msg, sk)` → `Uint8Array` | `sign_bytes` | Raw signature |
| `verify(msg, sig, pk, { context? })` → boolean | `verify(...)` → bool | `false` for a wrong or malformed signature; throws only for an unusable key |
| `encapsulate(pk)` → `{ sharedSecret, ciphertext }` | `encapsulate(pk)` → `(shared_secret, ciphertext)` | KEM, replaces ECDH |
| `decapsulate(ct, sk)` → `Uint8Array` | `decapsulate(ct, sk)` → bytes | A modified ciphertext yields a different secret (implicit rejection), not an error |
| `deriveKey(secret, { info, salt?, length? })` | `derive_key(secret, info, salt=None, length=32)` | HKDF-SHA256 |
| `symmetricEncrypt(data, key32, { aad? })` / `symmetricDecrypt` | `symmetric_encrypt` / `symmetric_decrypt` | AES-256-GCM, random nonce; rotate keys before 2^32 messages |
| `randomBytes(n)` | `random_bytes(n)` | OS randomness |
| `exportKey(key, "text" \| "bytes" \| "raw")` / `importKey(data, opts)` | `export_key` / `import_key` | `raw` = standard FIPS encodings, for interop with other libraries |
| `algorithms()` | `algorithms()` | List algorithms and sizes |

Rust: `pqckit::PQC::generate_key_pair()`, `PQC::encrypt(data, &public_key)`, `PQC::sign(message, &private_key)`, `PQC::verify(message, signature, &public_key)`; context variants at the crate root (`pqckit::encrypt(data, &pk, b"ctx")`, `pqckit::decrypt(&bytes, &sk, b"ctx")`, `pqckit::sign(msg, &sk, b"ctx")`). Keys: `PQC::import_public_key(text)`, `PQC::import_private_key(text)`, `.to_text()`. Text ciphertexts: `pqckit::encoding::ciphertext_to_text` / `ciphertext_from_text`. Errors: `pqckit::Error` with `.code()`.

Swift: `PQC.generateKeyPair()`, `PQC.encrypt(text, publicKey:)`, `PQC.decrypt(ct, privateKey:)`, `PQC.sign(msg, privateKey:)`, `PQC.verify(msg, signature:, publicKey:)`; errors are `PQCError` with `code`.

Kotlin: `PQC.generateKeyPair()`, `PQC.encrypt(text, publicKey)`, `PQC.decrypt(ct, privateKey)`, `PQC.sign(msg, privateKey)`, `PQC.verify(msg, signature, publicKey)`; errors are `PQCException` with `code`.

### Errors

`PQCError.code` (Kotlin `PQCException.code`): `UNSUPPORTED_ALGORITHM`, `INVALID_KEY`, `WRONG_KEY_TYPE`, `INVALID_CIPHERTEXT`, `UNSUPPORTED_VERSION`, `DECRYPTION_FAILED`, `INVALID_INPUT`, `RANDOM_FAILURE`, `IO_ERROR`, and in JavaScript `UNSUPPORTED_ENVIRONMENT` (no WebAssembly or no `crypto.getRandomValues`). Messages never contain secrets. Map them to HTTP 400 with only the code; `DECRYPTION_FAILED` intentionally does not say why.

### Context

`context` is authenticated but not stored. Decryption and verification must pass the same value. Use one constant per purpose and version, such as `"billing/invoices/v1"`, or include a record ID (`"users/42/ssn"`) to stop ciphertexts being swapped between rows. Signature contexts are limited to 255 bytes.

## Key storage

| Environment | Store private keys in |
| --- | --- |
| Servers, containers | Secret manager (AWS Secrets Manager, GCP Secret Manager, Azure Key Vault, Vault, Doppler, 1Password) injected as `PQC_ENCRYPTION_KEY` / `PQC_SIGNING_KEY` |
| Kubernetes | A `Secret` mounted as a file or env var, synced from a secret manager |
| Next.js, Vercel, Netlify | Server-side env vars only, read in `import "server-only"` modules; never `NEXT_PUBLIC_*` |
| Vite / CRA / SPA | Nowhere: SPAs must not hold service private keys. Fetch or embed the server's public key only |
| Tauri, Electron | OS keychain (for example the `keyring` crate) in the Rust or main process |
| iOS | Keychain with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` |
| Android | Encrypt with a Keystore-backed AES key (Jetpack Security `EncryptedFile`) |
| Browser end-to-end apps | Per-user keys generated in the browser, kept in IndexedDB, ideally wrapped with a key derived from the user's passphrase; tell the user any script on the origin can read them |

KMS/HSM services do not widely support ML-KEM or ML-DSA yet. Envelope pattern: keep the pqckit private key encrypted under a KMS key and decrypt it into memory at startup.

Loading pattern (Node.js):

```ts
async function loadKey(variable: string, generate: () => Promise<{ privateKey: string }>) {
  const privateKey = process.env[variable];
  if (!privateKey) {
    if (process.env.NODE_ENV === "production") throw new Error(`${variable} is not set`);
    console.warn(`${variable} is not set; using a temporary development key.`);
    return withPublic((await generate()).privateKey);
  }
  return withPublic(privateKey);
}
async function withPublic(privateKey: string) {
  return { privateKey, publicKey: await PQC.getPublicKey(privateKey) };
}
```

### Rotation

Store the key fingerprint (`inspectKey(publicKey).fingerprint`) next to each ciphertext or in a key ID column. Keep old private keys available for decryption until data is re-encrypted; encrypt new data with the new key. For signatures, publish the new public key before signing with it, and accept both during the overlap.

## Public key distribution and pinning

An attacker who can replace the public key in transit can read everything encrypted to it. Prefer, in order:

1. Ship the public key in the client build (a constant or `NEXT_PUBLIC_PQC_PUBLIC_KEY`: public keys may be public).
2. Fetch it from your API over HTTPS and compare `inspectKey(key).fingerprint` with a fingerprint shipped in the client.
3. Fetch it over HTTPS without pinning (protects stored and intermediary copies, but trusts the server and TLS for key delivery). Say so to the user.

## Storage formats and sizes

| Item | Text | Notes |
| --- | --- | --- |
| ML-KEM-768 public key | 1592 chars | `pqpk_` |
| ML-KEM-768 private key | 99 chars | `pqsk_` |
| ML-DSA-65 public key | about 2.6 K chars | |
| ML-DSA-65 private key | 56 chars | |
| Ciphertext overhead (ML-KEM-768) | 1109 bytes binary, about 1.5 K chars text | + 16 bytes per 64 KiB |
| ML-DSA-65 signature | 3309 bytes, 4412 chars | |

Use `TEXT` / `bytea` / `BLOB` columns, not `VARCHAR(255)`. Ciphertexts with prefixes `pqct_` can share a column with legacy values during migration.

## Testing

- Generate real keys in test setup (`generateKeyPair`) or load fixed test keys from fixtures. Never mock pqckit or substitute fake crypto.
- Test: round trip, wrong context → `DECRYPTION_FAILED`, tampered ciphertext → `DECRYPTION_FAILED`, wrong key type → `WRONG_KEY_TYPE`, modified message → `verify` is `false`.
- Under Jest with jsdom, make sure `crypto.getRandomValues` and `WebAssembly` exist (Node 18+ provides them; use the `node` test environment if jsdom hides them).
