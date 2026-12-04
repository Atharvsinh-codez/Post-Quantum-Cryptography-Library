# pqckit for JavaScript and TypeScript

Post-quantum encryption and signatures for Node.js, browsers, Next.js, React, Tauri, Electron, and any bundler. ML-KEM (FIPS 203), ML-DSA (FIPS 204), and SLH-DSA (FIPS 205), compiled from a Rust core to WebAssembly.

```sh
npm install @pqckit/core
```

```ts
import { PQC } from "@pqckit/core";

const keys = await PQC.generateKeyPair();                         // ML-KEM-768
const encrypted = await PQC.encrypt("Hello, World!", keys.publicKey);
const decrypted = await PQC.decrypt(encrypted, keys.privateKey);

const signer = await PQC.generateSigningKeyPair();                // ML-DSA-65
const signature = await PQC.sign("message", signer.privateKey);
const valid = await PQC.verify("message", signature, signer.publicKey);
```

- One import for Node.js (ESM and CommonJS) and browsers. The WebAssembly module is embedded, so no bundler configuration is needed.
- Keys, ciphertexts, and signatures are strings (`pqpk_`, `pqsk_`, `pqct_`, base64url) and interoperate with the Python, Rust, Swift, Kotlin, and C bindings.
- Full TypeScript types. Errors are `PQCError` with a stable `code`.

## API

| Method | Returns |
| --- | --- |
| `generateKeyPair({ algorithm? })` | `{ publicKey, privateKey }` (ML-KEM-768, ML-KEM-1024, X-Wing) |
| `generateSigningKeyPair({ algorithm? })` | `{ publicKey, privateKey }` (ML-DSA-44/65/87, SLH-DSA) |
| `encrypt(data, publicKey, { context? })` / `decrypt(...)` | text ciphertext / text |
| `encryptBytes` / `decryptBytes` | `Uint8Array` |
| `encryptJSON` / `decryptJSON` | text ciphertext / parsed value |
| `encryptFile(src, dest, key)` / `decryptFile` | Node.js only, bounded memory |
| `encryptStream(key)` / `decryptStream(key)` | `TransformStream` |
| `sign(message, privateKey, { context? })` / `signBytes` | base64url / `Uint8Array` |
| `verify(message, signature, publicKey, { context? })` | `boolean` |
| `encapsulate(publicKey)` / `decapsulate(ciphertext, privateKey)` | shared secret (replaces ECDH) |
| `deriveKey(secret, { info, salt?, length? })` | HKDF-SHA256 |
| `symmetricEncrypt(data, key, { aad? })` / `symmetricDecrypt` | AES-256-GCM |
| `exportKey(key, "text" \| "bytes" \| "raw")` / `importKey(data, options)` | key formats |
| `getPublicKey(privateKey)`, `inspectKey(key)`, `randomBytes(n)`, `algorithms()` | |

All methods are async. Full reference: [docs/api.md](https://github.com/Atharvsinh-codez/post-quantum-cryptography-kit/blob/main/docs/api.md).

## Platform notes

- **Node.js 18+.** Encrypting a short message takes well under a millisecond.
- **Browsers.** Needs WebAssembly and `crypto.getRandomValues`. With a Content Security Policy, allow `'wasm-unsafe-eval'`. The package adds about 200 KB gzipped; load it lazily with `await import("@pqckit/core")` if that matters.
- **Next.js.** Works in client and server code with the Node.js runtime. The Edge runtime is not supported yet.
- **React Native.** Hermes has no WebAssembly; use the native Swift and Kotlin bindings.

See [docs/platforms.md](https://github.com/Atharvsinh-codez/post-quantum-cryptography-kit/blob/main/docs/platforms.md).

## Security

Version 0.1.0 has not been independently audited. Read [docs/security.md](https://github.com/Atharvsinh-codez/post-quantum-cryptography-kit/blob/main/docs/security.md) for the guarantees and limitations. JavaScript cannot wipe strings from memory; keep private keys on servers or in native code where you can.

## Building from source

Requires Rust with the `wasm32-unknown-unknown` target and `wasm-bindgen-cli` 0.2.130.

```sh
npm ci
npm run build
npm test
```

License: Apache-2.0.
