---
name: Add-Post-Quantum-Cryptography
description: Add post-quantum encryption, signatures, or key exchange to an application with the pqckit library (ML-KEM, ML-DSA, SLH-DSA, X-Wing hybrid, HPKE, AES-256-GCM). Use when the user asks to make an app quantum-safe or quantum-resistant, add post-quantum or PQC crypto, replace RSA, ECDH, ECDSA, or Ed25519, encrypt data end-to-end or at rest, sign data, or protect against "harvest now, decrypt later", in JavaScript/TypeScript (Next.js, React, Express, browsers, Tauri), Python (FastAPI, Django, Flask), Rust, Swift/iOS, Kotlin/Android, or C.
license: Apache-2.0
---

# Add post-quantum cryptography with pqckit

pqckit is an open-source library with one API in JavaScript/TypeScript, Python, Rust, Swift, Kotlin, and C. Keys, ciphertexts, and signatures are strings that interoperate across all of them.

- Repository: https://github.com/Atharvsinh-codez/post-quantum-cryptography-kit
- Status: 0.1.0 pre-release, **not independently audited**. Say this to the user; do not describe pqckit as audited, certified, or FIPS-validated.
- Defaults: encryption ML-KEM-768 (FIPS 203) in HPKE (RFC 9180) with AES-256-GCM; signatures ML-DSA-65 (FIPS 204).

## Non-negotiable rules

1. **Never write cryptography yourself.** No hand-rolled ML-KEM, AES, hashing, padding, nonces, random numbers, or "simplified" or mock crypto, not even in tests or demos. Call pqckit for every cryptographic operation.
2. **Private keys (`pqsk_...`) stay where they are used**: on the server, in native code, or in the OS keychain. Never send them to a browser, put them in `NEXT_PUBLIC_*` / `VITE_*` variables, commit them, log them, or include them in error messages. Public keys (`pqpk_...`) are safe to share.
3. **Load keys from configuration** (environment variable or secret manager). Generate them once with the CLI or a one-off script, never on every start in production.
4. **Use a `context` string per purpose** (for example `"orders/v1"`) on both encrypt and decrypt, so a ciphertext cannot be replayed into another feature.
5. **Keep TLS.** pqckit protects data at rest, end-to-end payloads, and signatures. It does not replace HTTPS. For transport, enable the `X25519MLKEM768` TLS group (see [references/migration.md](references/migration.md)).
6. **Return only the error code** (`error.code`, such as `DECRYPTION_FAILED`) to clients. Never return stack traces or plaintext.
7. **Be honest with the user** about what each change protects and what it does not (see "What encryption does not give you" below).

## Workflow

Follow these steps in order. Ask the user only when a decision changes the design (for example, which party holds the private key).

### 1. Understand what needs protecting

Find the data and the trust boundary before writing code. Search for existing crypto (`crypto.subtle`, `node:crypto`, `jsonwebtoken`, `jose`, `cryptography`, `PyNaCl`, `rsa`, `ring`, `CryptoKit`, `javax.crypto`) and for sensitive fields (tokens, PII, health, payment, messages, files).

Pick the operation:

| Goal | pqckit operation |
| --- | --- |
| Only the server (or a specific recipient) can read data the client sends | `encrypt` with the recipient's public key, `decrypt` with its private key |
| Encrypt database fields, files, or backups at rest | `encrypt` / `encryptJSON` / `encryptFile` to a service key |
| Prove data came from you and was not changed (receipts, webhooks, licenses, updates) | `sign` / `verify` |
| Agree on a shared key between two parties (replaces ECDH) | `encapsulate` / `decapsulate`, then `deriveKey` |
| Fast symmetric encryption with a key you already share | `symmetricEncrypt` / `symmetricDecrypt` |
| Hybrid protection (classical + post-quantum) | Generate keys with `algorithm: "X-Wing"` |

Read [references/algorithms.md](references/algorithms.md) if the user asks for a specific security level or hybrid mode.

### 2. Install pqckit

JavaScript is published on npm as `@pqckit/core` (the unscoped name `pqckit` is not available on npm; never install it). Python is published on PyPI as `pqckit` (`pip install pqckit`). Rust may not be published yet: check with `cargo search pqckit`, and if it is missing, build it from source as described in [references/integration.md](references/integration.md#install) and tell the user.

| Stack | Package |
| --- | --- |
| Node.js 18+, browsers, Next.js, React, Vue, Svelte, Vite, Electron, Tauri webview | `@pqckit/core` (npm) |
| Python 3.9+ (FastAPI, Django, Flask, scripts) | `pqckit` (PyPI) |
| Rust, Tauri commands | `pqckit` (crates.io) |
| iOS, macOS (Swift) | `packages/swift` (SwiftPM + XCFramework) |
| Android, JVM (Kotlin, Java) | `packages/kotlin` + JNI libraries |
| React Native | Native module over the Swift and Kotlin packages (the npm package cannot run on Hermes) |
| Go, C#, PHP, Ruby, Dart/Flutter, C++ | C ABI in `packages/ffi` |
| Vercel Edge, Cloudflare Workers | Not supported yet; use a Node.js function |

### 3. Create and store keys

```sh
pqckit keygen --public server.pub --private server.key                      # encryption, ML-KEM-768
pqckit keygen --algorithm signing --public signer.pub --private signer.key  # signing, ML-DSA-65
```

Or in code: `await PQC.generateKeyPair()` / `PQC.generate_key_pair()`. Put the private key in the project's secret store as `PQC_ENCRYPTION_KEY` / `PQC_SIGNING_KEY` and add a placeholder to `.env.example`, never the real value. Store only the private key; derive the public key at startup with `getPublicKey`. See [references/integration.md](references/integration.md#key-storage) for each platform.

### 4. Write the integration

Use the framework recipe that matches the project:

- Next.js (App Router, route handlers, Server Actions): [examples/nextjs.md](examples/nextjs.md)
- Express / any Node.js server, React or other browser clients: [examples/express-react.md](examples/express-react.md)
- FastAPI, Django, Flask: [examples/python.md](examples/python.md)
- Tauri (Rust commands + webview): [examples/tauri.md](examples/tauri.md)
- iOS, Android, React Native: [examples/mobile.md](examples/mobile.md)

The standard client-to-server pattern:

1. The server loads its private keys once and exposes its public keys (for example `GET /api/keys`).
2. The client pins the server public key (ships it in the build or checks its `inspectKey(...).fingerprint`), then encrypts with a context.
3. The server decrypts with the same context, validates the decrypted value like any untrusted input, and signs anything the client must trust.

Core API (JavaScript is async; Python, Rust, Swift, Kotlin are synchronous):

```ts
import { PQC, PQCError } from "@pqckit/core";
const { publicKey, privateKey } = await PQC.generateKeyPair();
const ct = await PQC.encrypt("secret", publicKey, { context: "app/v1" });   // "pqct_..."
const pt = await PQC.decrypt(ct, privateKey, { context: "app/v1" });
const sig = await PQC.sign(message, signingPrivateKey);                      // base64url
const ok = await PQC.verify(message, sig, signingPublicKey);                // false on mismatch
```

```python
from pqckit import PQC, PQCError
public_key, private_key = PQC.generate_key_pair()
ct = PQC.encrypt("secret", public_key, context="app/v1")
pt = PQC.decrypt(ct, private_key, context="app/v1")
```

The full API, errors, and names in every language are in [references/integration.md](references/integration.md#api).

### 5. Migrate existing crypto (if any)

When replacing RSA, ECDH, ECDSA/EdDSA, or JWT signing, follow [references/migration.md](references/migration.md). Keep reading old data with the old code until it is re-encrypted, and version stored ciphertexts so both can coexist.

### 6. Verify

- Add a round-trip test (encrypt then decrypt, sign then verify) and a negative test (wrong context or tampered ciphertext raises `DECRYPTION_FAILED`; a modified message makes `verify` return `false`). Use real keys from `generateKeyPair`; never mock pqckit.
- Run the project's build, type checks, and tests. For web apps, load the page and exercise the feature in a browser.
- Grep the diff for `pqsk_` to make sure no private key was committed, and check that no private key reaches client bundles.

### 7. Report to the user

State what is now protected, with which algorithm, where keys live, what the user must do (create secrets in production, rotate keys), and the limits: pqckit is pre-release and unaudited, and the protections listed below are not automatic.

## What encryption does not give you

- **No sender authentication.** Anyone with the public key can encrypt. If the receiver must know who sent the data, also sign it, or authenticate the request (session, API key).
- **No forward secrecy** for `encrypt`: whoever later steals the private key can read all past messages. For sessions, use a fresh `encapsulate` per session and discard the secret afterwards.
- **No replay protection.** Include a timestamp or nonce in the plaintext and check it if replays matter.
- **Metadata is visible.** Ciphertext length reveals approximate plaintext length.

## Platform gotchas

- **Next.js / Vercel**: route handlers using pqckit need `export const runtime = "nodejs"` (the Edge runtime cannot compile WebAssembly from bytes). Keep private-key modules `import "server-only"`.
- **Content Security Policy**: browsers and Tauri webviews need `'wasm-unsafe-eval'` in `script-src`, or pqckit fails with `UNSUPPORTED_ENVIRONMENT`.
- **Bundle size**: the JavaScript package is about 200 KB gzipped. In browsers, load it lazily: `const { PQC } = await import("@pqckit/core")`.
- **Mobile**: call Swift and Kotlin APIs off the main thread. The Secure Enclave and Android Keystore do not support post-quantum keys; store pqckit private keys in the Keychain, or encrypt them with a Keystore AES key.
- **Sizes**: an ML-KEM-768 public key is 1592 characters, ciphertexts add about 1.1 KB, ML-DSA-65 signatures are 3309 bytes (4412 characters). Check column sizes, header limits, and cookie limits (4 KB) before storing them there.
- **Python async**: pqckit calls are CPU-bound and synchronous. In FastAPI, use plain `def` endpoints or `run_in_threadpool` for heavy work.
