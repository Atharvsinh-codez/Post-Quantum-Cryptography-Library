<h1 align="center">pqckit</h1>

<p align="center"><b>Post-quantum cryptography for every developer, every agent, and every project.</b></p>

<p align="center">
  <a href="https://www.npmjs.com/package/@pqckit/core"><img src="https://img.shields.io/npm/v/%40pqckit%2Fcore?label=npm" alt="npm version"></a>
  <a href="https://pypi.org/project/pqckit/"><img src="https://img.shields.io/pypi/v/pqckit?label=PyPI" alt="PyPI version"></a>
  <a href="https://github.com/Atharvsinh-codez/post-quantum-cryptography-kit/actions/workflows/ci.yml"><img src="https://github.com/Atharvsinh-codez/post-quantum-cryptography-kit/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="Apache 2.0 license"></a>
</p>

<p align="center">
  <a href="docs/guide.md"><b>Add it to your project</b></a> ·
  <a href="docs/learn.md"><b>Learn how it works</b></a> ·
  <a href="docs/api.md">API</a> ·
  <a href="examples">Examples</a> ·
  <a href="skills/add-post-quantum-cryptography">Agent skill</a>
</p>

In 1994, Peter Shor proved that a quantum computer can break RSA and elliptic-curve cryptography, which protect almost everything online. Attackers do not need that machine today. They can save your encrypted data now and decrypt it later.

pqckit lets you protect your data against that today, in three lines that are the same in every language:

```js
const keys = await PQC.generateKeyPair();
const encrypted = await PQC.encrypt("Hello, World!", keys.publicKey);
const decrypted = await PQC.decrypt(encrypted, keys.privateKey);
```

It uses the NIST standards ML-KEM (FIPS 203), ML-DSA (FIPS 204), and SLH-DSA (FIPS 205), with HPKE (RFC 9180), HKDF-SHA256, and AES-256-GCM. There are no algorithms to pick, no parameters to tune, and no nonces to manage. Keys, ciphertexts, and signatures are plain strings that work across every binding.

> **Status: 0.1.0, pre-release.** pqckit has not had an independent security audit. The cryptographic primitives come from established open-source implementations (see [Under the hood](#under-the-hood)), and the test suite checks them against NIST test vectors, but you should read [docs/security.md](docs/security.md) before relying on it for production data. Published on npm as [`@pqckit/core`](https://www.npmjs.com/package/@pqckit/core) and on PyPI as [`pqckit`](https://pypi.org/project/pqckit/); the Rust crates are not on crates.io yet.

## Contents

- [Add post-quantum encryption to your project](#add-post-quantum-encryption-to-your-project)
- [Students and learners](#students-and-learners)
- [Why](#why)
- [Platforms and maturity](#platforms-and-maturity)
- [Install](#install)
- [Quick start](#quick-start) (JavaScript, Python, Rust, Swift, Kotlin, C, CLI)
- [What you can do](#what-you-can-do)
- [Algorithms](#algorithms)
- [Examples](#examples)
- [Documentation](#documentation)
- [Under the hood](#under-the-hood)
- [Limitations](#limitations)
- [For AI agents](#for-ai-agents)
- [Contributing, security, license](#contributing)

## Add post-quantum encryption to your project

There are two ways. Both take a few minutes. The full walkthrough, with recipes for databases, browsers, webhooks, files, and existing RSA data, is in **[docs/guide.md](docs/guide.md)**.

### Way 1: ask your coding agent

pqckit ships an agent skill, **Add-Post-Quantum-Cryptography**, for Claude Code, Codex, Cursor, GitHub Copilot, Factory Droid, and any tool that reads Agent Skills.

```sh
git clone --depth 1 https://github.com/Atharvsinh-codez/post-quantum-cryptography-kit /tmp/pqckit
mkdir -p .claude/skills && cp -R /tmp/pqckit/skills/add-post-quantum-cryptography .claude/skills/
```

Then say what you want:

> Add post-quantum encryption to the messages in this app.

The agent finds the right places, adds pqckit with real library calls, keeps private keys on the server, and reports what is and is not protected. Paths for other tools are in the [skill README](skills/add-post-quantum-cryptography/README.md).

### Way 2: three steps by hand

**1. Install**

```sh
npm install @pqckit/core     # JavaScript / TypeScript
pip install pqckit           # Python
```

**2. Create your keys once**, and store the private key as a server-side secret (an environment variable or a secret manager):

```sh
node --input-type=module -e 'import { PQC } from "@pqckit/core"; const k = await PQC.generateKeyPair(); console.log("PQC_PUBLIC_KEY=" + k.publicKey + "\nPQC_PRIVATE_KEY=" + k.privateKey);'
```

**3. Encrypt with the public key, decrypt with the private key**

```js
import { PQC } from "@pqckit/core";

// Anywhere: the browser, a mobile app, another service. The public key is safe to share.
const encrypted = await PQC.encrypt("card ending 4242", process.env.PQC_PUBLIC_KEY, { context: "payments/v1" });

// Only on your server, where the private key lives.
const decrypted = await PQC.decrypt(encrypted, process.env.PQC_PRIVATE_KEY, { context: "payments/v1" });
```

`encrypted` is a plain string starting with `pqct_`. Save it in your database, send it in JSON, or put it in a file.

| You want to | Read |
| --- | --- |
| Encrypt database fields, browser-to-server data, or files | [docs/guide.md](docs/guide.md#recipes) |
| Sign webhooks, API responses, or releases | [docs/guide.md](docs/guide.md#sign-and-verify) |
| Replace RSA, ECDH, ECDSA, or EdDSA in existing code | [docs/migration](docs/migration/README.md) |
| Start from a working app | [examples](#examples): Next.js, React, Express, FastAPI, Flask, Django, Tauri |

## Students and learners

New to post-quantum cryptography? **[docs/learn.md](docs/learn.md)** explains the problem in plain words and has seven short labs you can run on your laptop with the real algorithms: encrypt a message, watch tampering get detected, sign something, see what a KEM does, and compare key sizes. It ends with a learning path, project ideas, and questions to test yourself. Teachers are welcome to use it in courses.

## Why

A large enough quantum computer would break RSA, ECDH, ECDSA, and EdDSA. Data encrypted today can be recorded now and decrypted later ("harvest now, decrypt later"), so anything that must stay confidential for years should move to post-quantum key establishment now. Signatures matter later, but migrations take years.

The standards are final, but using them correctly still means choosing parameter sets, combining a KEM with a KDF and an AEAD, handling nonces, encoding keys, and keeping formats compatible across languages. pqckit does all of that once, correctly, in a Rust core, and exposes it with the same API everywhere.

## Platforms and maturity

| Binding | Package | Runs on | Status |
| --- | --- | --- | --- |
| JavaScript / TypeScript | `@pqckit/core` (npm) | Node.js 18+, browsers, Next.js, React, Vue, Svelte, Electron, Tauri webviews, web workers | Beta. Tested in CI on Node 18-24; the browser build is exercised in Chromium through the examples. |
| Python | `pqckit` (PyPI) | CPython 3.9+ on Linux, macOS, Windows; FastAPI, Django, Flask | Beta. Tested in CI on all three OSes. |
| Rust | `pqckit` (crates.io) + `pqckit` CLI | Any Rust target with `std`, including Tauri | Beta. |
| WebAssembly | inside the npm package | Any runtime with WebAssembly and `crypto.getRandomValues` | Beta. |
| Swift | `packages/swift` (SwiftPM) | iOS 13+, macOS 11+, tvOS, watchOS, visionOS, Linux | Beta, built from source. Tested in CI on macOS and Linux; iOS Simulator build in CI. |
| Kotlin / Android / JVM | `packages/kotlin` | Android (arm64, armv7, x86_64, x86), desktop JVM 17+ | Beta, built from source. JNI tested on the desktop JVM; Android libraries built in CI. |
| C / C++ | `packages/ffi` | Anything that links C: C++, Go (cgo), C# (P/Invoke), PHP FFI, Ruby, Dart/Flutter, Zig | Beta. ABI may change before 1.0. |

Not supported yet: React Native's Hermes engine (no WebAssembly; use the Swift and Kotlin bindings through a native module, see [docs/platforms.md](docs/platforms.md#react-native)), and edge runtimes that forbid compiling WebAssembly at runtime (Vercel Edge, Cloudflare Workers). Go, Java (without Kotlin), PHP, and .NET packages are planned; until then they can use the C ABI.

## Install

```sh
npm install @pqckit/core        # JavaScript / TypeScript (npm)
pip install pqckit              # Python 3.9+ (PyPI): wheels for Linux, macOS, Windows
```

The npm package is scoped (`@pqckit/core`) because npm reserves names that look similar to existing packages. Rust (`cargo add pqckit`) is not on crates.io yet; build it, or any package, from source:

```sh
git clone https://github.com/Atharvsinh-codez/post-quantum-cryptography-kit pqckit
cd pqckit

# JavaScript / TypeScript from source (only needed for development; needs Rust, the wasm32 target, and wasm-bindgen-cli 0.2.130)
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130 --locked
cd packages/javascript && npm ci && npm run build && npm pack   # then: npm install ./pqckit-core-0.1.0.tgz

# Python from source (needs Rust)
pip install maturin && pip install ./packages/python

# Rust: add a path or git dependency
#   pqckit = { git = "https://github.com/Atharvsinh-codez/post-quantum-cryptography-kit" }
# CLI
cargo install --path packages/rust
```

Once the Rust crates are released: `cargo add pqckit`.

Swift, Kotlin/Android, and C: see [packages/swift](packages/swift/README.md), [packages/kotlin](packages/kotlin/README.md), and [packages/ffi](packages/ffi/README.md).

## Quick start

### JavaScript / TypeScript

```ts
import { PQC } from "@pqckit/core";

// Encryption (ML-KEM-768)
const keys = await PQC.generateKeyPair();
const encrypted = await PQC.encrypt("Hello, World!", keys.publicKey);   // "pqct_..."
const decrypted = await PQC.decrypt(encrypted, keys.privateKey);

// Signatures (ML-DSA-65)
const signer = await PQC.generateSigningKeyPair();
const signature = await PQC.sign("message", signer.privateKey);
const valid = await PQC.verify("message", signature, signer.publicKey); // true
```

The same import works in Node.js, browsers, and every bundler. All methods are async.

### Python

```python
from pqckit import PQC

public_key, private_key = PQC.generate_key_pair()
encrypted = PQC.encrypt("Hello, World!", public_key)
decrypted = PQC.decrypt(encrypted, private_key)

sign_public, sign_private = PQC.generate_signing_key_pair()
signature = PQC.sign("message", sign_private)
assert PQC.verify("message", signature, sign_public)
```

### Rust

```rust
use pqckit::PQC;

let keys = PQC::generate_key_pair()?;
let encrypted = PQC::encrypt("Hello, World!", &keys.public_key)?;
let decrypted = PQC::decrypt(&encrypted, &keys.private_key)?;

let signer = PQC::generate_signing_key_pair()?;
let signature = PQC::sign("message", &signer.private_key)?;
assert!(PQC::verify("message", &signature, &signer.public_key)?);
```

### Swift (iOS, macOS)

```swift
import PQCKit

let keys = try PQC.generateKeyPair()
let encrypted = try PQC.encrypt("Hello, World!", publicKey: keys.publicKey)
let decrypted = try PQC.decrypt(encrypted, privateKey: keys.privateKey)
```

### Kotlin (Android, JVM)

```kotlin
import io.github.pqckit.PQC

val keys = PQC.generateKeyPair()
val encrypted = PQC.encrypt("Hello, World!", keys.publicKey)
val decrypted = PQC.decrypt(encrypted, keys.privateKey)
```

### C

```c
PqcBuffer pub = {0}, priv = {0}, ct = {0}, pt = {0};
pqc_generate_key_pair(NULL, &pub, &priv);
pqc_encrypt((const uint8_t *)"Hello", 5, (const char *)pub.data, NULL, 0, 1, &ct);
pqc_decrypt(ct.data, ct.len, (const char *)priv.data, NULL, 0, &pt);
pqc_buffer_free(&pub); pqc_buffer_free(&priv); pqc_buffer_free(&ct); pqc_buffer_free(&pt);
```

### Command line

```sh
pqckit keygen --public alice.pub --private alice.key
pqckit encrypt --key alice.pub --in report.pdf --out report.pdf.pqc
pqckit decrypt --key alice.key --in report.pdf.pqc --out report.pdf
pqckit keygen --algorithm signing --public release.pub --private release.key
pqckit sign --key release.key --in app.tar.gz --out app.tar.gz.sig
pqckit verify --key release.pub --signature app.tar.gz.sig --in app.tar.gz
```

## What you can do

Every binding has the same operations (names follow each language's conventions):

| Operation | JavaScript | Python | Notes |
| --- | --- | --- | --- |
| Encryption key pair | `generateKeyPair({ algorithm })` | `generate_key_pair(algorithm)` | ML-KEM-768 by default |
| Signing key pair | `generateSigningKeyPair({ algorithm })` | `generate_signing_key_pair(algorithm)` | ML-DSA-65 by default |
| Encrypt / decrypt text | `encrypt`, `decrypt` | `encrypt`, `decrypt` | Text ciphertext `pqct_...` |
| Encrypt / decrypt bytes | `encryptBytes`, `decryptBytes` | `encrypt_bytes`, `decrypt_bytes` | Compact binary ciphertext |
| Encrypt / decrypt JSON | `encryptJSON`, `decryptJSON` | `encrypt_json`, `decrypt_json` | |
| Files (bounded memory) | `encryptFile`, `decryptFile` (Node) | `encrypt_file`, `decrypt_file` | Output written only if it authenticates |
| Streams | `encryptStream`, `decryptStream` | | Web `TransformStream` |
| Sign / verify | `sign`, `verify`, `signBytes` | `sign`, `verify`, `sign_bytes` | `verify` returns `false` on mismatch |
| Shared secrets (replaces ECDH) | `encapsulate`, `decapsulate` | `encapsulate`, `decapsulate` | 32-byte secret |
| Key derivation | `deriveKey` | `derive_key` | HKDF-SHA256 |
| Symmetric encryption | `symmetricEncrypt`, `symmetricDecrypt` | `symmetric_encrypt`, `symmetric_decrypt` | AES-256-GCM |
| Keys | `exportKey`, `importKey`, `getPublicKey`, `inspectKey` | `export_key`, `import_key`, `get_public_key`, `inspect_key` | Formats `text`, `bytes`, `raw` |
| Domain separation | `{ context }` option | `context=` argument | Binds a ciphertext or signature to a purpose |

Errors are `PQCError` with a stable `code` in every language: `UNSUPPORTED_ALGORITHM`, `INVALID_KEY`, `WRONG_KEY_TYPE`, `INVALID_CIPHERTEXT`, `UNSUPPORTED_VERSION`, `DECRYPTION_FAILED`, `INVALID_INPUT`, `RANDOM_FAILURE`, `IO_ERROR` (plus `UNSUPPORTED_ENVIRONMENT` in JavaScript). Messages never contain keys or plaintext.

Full reference: [docs/api.md](docs/api.md).

## Algorithms

| Purpose | Default | Also available |
| --- | --- | --- |
| Encryption and key establishment | **ML-KEM-768** (FIPS 203, category 3) | ML-KEM-1024 (category 5), X-Wing (X25519 + ML-KEM-768 hybrid) |
| Signatures | **ML-DSA-65** (FIPS 204, category 3) | ML-DSA-44, ML-DSA-87, all 12 SLH-DSA parameter sets (FIPS 205) |
| Symmetric | AES-256-GCM, HKDF-SHA256 | |

The key decides the algorithm, so `encrypt`, `decrypt`, `sign`, and `verify` never take an algorithm argument. See [docs/algorithms.md](docs/algorithms.md) for when to choose something other than the default, and the sizes of keys, ciphertexts, and signatures.

## Examples

Working, tested examples in [`examples/`](examples):

| Example | Shows |
| --- | --- |
| [Next.js](examples/nextjs) | Browser encrypts to the server's key; route handler decrypts; Server Action signs |
| [React (Vite)](examples/react) | Encrypt, decrypt, sign, and verify in the browser |
| [Express](examples/express) | Encrypted JSON API with signed receipts |
| [FastAPI](examples/fastapi), [Flask](examples/flask), [Django](examples/django) | The same API in Python, with tests |
| [Tauri 2](examples/tauri) | Webview encrypts with JavaScript, Rust commands decrypt and sign |

## Documentation

- [Add post-quantum encryption to your project](docs/guide.md): step by step, with recipes and a production checklist
- [Learn post-quantum cryptography](docs/learn.md): for students and newcomers, with hands-on labs
- [API reference](docs/api.md)
- [Algorithms and sizes](docs/algorithms.md)
- [Wire formats](docs/formats.md)
- [Platforms](docs/platforms.md): Node.js, browsers, Next.js, Tauri, Electron, iOS, Android, React Native, Flutter
- [Security model and limitations](docs/security.md)
- [Key management](docs/key-management.md)
- Migration guides: [overview](docs/migration/README.md), [from RSA](docs/migration/rsa.md), [from ECDH/X25519](docs/migration/ecdh.md), [from ECDSA/EdDSA](docs/migration/ecdsa-eddsa.md), [TLS vs. application-layer encryption](docs/migration/tls.md)

## Under the hood

pqckit does not implement the post-quantum algorithms itself. The Rust core combines established implementations from the [RustCrypto](https://github.com/RustCrypto) project and the [`hpke`](https://github.com/rozbb/rust-hpke) crate:

| Function | Implementation |
| --- | --- |
| ML-KEM, X-Wing, HPKE | `hpke` 0.15 (ML-KEM from RustCrypto `ml-kem`, X25519 from `x25519-dalek`) |
| ML-DSA | RustCrypto `ml-dsa` 0.1 |
| SLH-DSA | RustCrypto `slh-dsa` 0.2 |
| AES-256-GCM, HKDF, SHA-2 | RustCrypto `aes-gcm`, `hkdf`, `sha2` |
| Randomness | `getrandom` (the operating system's generator; `crypto.getRandomValues` in WebAssembly) |

Every binding (WebAssembly, Python via PyO3, C ABI, JNI, Swift) calls the same core, so formats and behavior are identical. The tests include NIST ACVP vectors for ML-KEM, ML-DSA, and SLH-DSA, cross-checks against the independent [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum) implementation, and cross-language tests between JavaScript, Python, and Rust.

Encryption is HPKE base mode (RFC 9180) with the KEM identifiers from draft-ietf-hpke-pq, HKDF-SHA256, and AES-256-GCM, applied to 64 KiB chunks so files of any size can be streamed. See [docs/formats.md](docs/formats.md).

## Limitations

- No independent audit yet. The underlying RustCrypto ML-DSA and SLH-DSA crates are also pre-1.0.
- `encrypt` does not authenticate the sender (like RSA-OAEP or HPKE base mode). Sign the message too if the recipient needs to know who sent it.
- `encrypt` has no forward secrecy: anyone who later obtains the private key can decrypt old ciphertexts. Use `encapsulate` with fresh keys per session if you need it.
- JavaScript cannot reliably wipe memory, so keys and plaintexts in JavaScript strings stay in memory until garbage collected. The Rust core wipes its own copies.
- X-Wing follows an IETF draft; its format could change before it becomes an RFC.
- pqckit does not do TLS. For transport security, use a TLS stack with post-quantum key exchange (see [docs/migration/tls.md](docs/migration/tls.md)).

## For AI agents

- [AGENTS.md](AGENTS.md): how to work in this repository.
- [llms.txt](llms.txt) and [llms-full.txt](llms-full.txt): the library summarized for language models.
- [context.txt](context.txt) and [rlm.txt](rlm.txt): compact context for agents adding pqckit to a project.
- [Add-Post-Quantum-Cryptography skill](skills/add-post-quantum-cryptography): an agent skill for Claude Code, Codex, Cursor, GitHub Copilot, and Factory Droid that adds pqckit to an existing project.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md). Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
