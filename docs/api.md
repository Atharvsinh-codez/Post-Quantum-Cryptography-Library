# API reference

The API is the same in every binding. This page documents it once, with JavaScript and Python signatures. Swift, Kotlin, Rust, and C use the same names in their own style; see the table at the end and each package's README.

General rules:

- **Keys are strings.** Public keys start with `pqpk_`, private keys with `pqsk_`. Store them anywhere text fits. The key identifies its algorithm, so operations never take an algorithm argument.
- **Data** is text (encoded as UTF-8) or bytes. In JavaScript, `Data = string | ArrayBuffer | ArrayBufferView` (`Uint8Array`, `Buffer`, ...). In Python, `str | bytes | bytearray | memoryview`.
- **JavaScript is async.** Every method returns a promise (the WebAssembly module loads on first use). Python, Rust, Swift, Kotlin, and C are synchronous.
- **Errors** are `PQCError` with a stable `code` (see [Errors](#errors)).

## Keys

### generateKeyPair / generate_key_pair

```ts
PQC.generateKeyPair(options?: { algorithm?: "ML-KEM-768" | "ML-KEM-1024" | "X-Wing" }): Promise<{ publicKey: string; privateKey: string }>
```
```python
PQC.generate_key_pair(algorithm: str | None = None) -> tuple[str, str]  # (public_key, private_key)
```

Creates an encryption key pair. Default: ML-KEM-768.

### generateSigningKeyPair / generate_signing_key_pair

```ts
PQC.generateSigningKeyPair(options?: { algorithm?: SignatureAlgorithm }): Promise<KeyPair>
```
```python
PQC.generate_signing_key_pair(algorithm: str | None = None) -> tuple[str, str]
```

Creates a signing key pair. Default: ML-DSA-65. Also `ML-DSA-44`, `ML-DSA-87`, and `SLH-DSA-{SHA2,SHAKE}-{128,192,256}{s,f}`.

### getPublicKey / get_public_key

Recomputes the public key from a private key. Useful when you only store the private key.

### inspectKey / inspect_key

```ts
PQC.inspectKey(key: string): Promise<{ type: "public" | "private"; algorithm: string; usage: "encryption" | "signing"; fingerprint: string }>
```

Describes a key without revealing it. `fingerprint` is the SHA-256 of the public key in lowercase hex, identical for both halves of a pair. Compare fingerprints out of band to check you have the right public key.

### exportKey / export_key, importKey / import_key

```ts
PQC.exportKey(key: string, format?: "text"): Promise<string>
PQC.exportKey(key: string, format: "bytes" | "raw"): Promise<Uint8Array>
PQC.importKey(data: Data, options?: { format?: "text" | "bytes" | "raw"; type?: "public" | "private"; algorithm?: string }): Promise<string>
```
```python
PQC.export_key(key: str, format: str = "text") -> str | bytes
PQC.import_key(data, format=None, type=None, algorithm=None) -> str
```

Formats:

- `text`: the `pqpk_` / `pqsk_` string.
- `bytes`: the versioned binary container (the text form without base64url). Self-describing.
- `raw`: the encoding defined by the algorithm's standard, for interoperability with other libraries: the FIPS 203 encapsulation key, the FIPS 204/205 public key, the X-Wing public key, or the private seed (ML-KEM: 64-byte `d || z`; ML-DSA: 32-byte `xi`; X-Wing: 32 bytes; SLH-DSA: the FIPS 205 private key). Importing `raw` needs `type` and `algorithm`.

`importKey` validates the key and returns its text form. `format` defaults to `text` for strings and `bytes` for binary input.

## Encryption

Encryption is HPKE (RFC 9180) with ML-KEM or X-Wing, HKDF-SHA256, and AES-256-GCM. Anyone with the public key can encrypt; only the private key decrypts. Each call uses a fresh encapsulation, so encrypting the same message twice gives different ciphertexts.

### encrypt / decrypt (text)

```ts
PQC.encrypt(data: Data, publicKey: string, options?: { context?: Data }): Promise<string>   // "pqct_..."
PQC.decrypt(ciphertext: Data, privateKey: string, options?: { context?: Data }): Promise<string>
```
```python
PQC.encrypt(data, public_key, context=None) -> str
PQC.decrypt(ciphertext, private_key, context=None) -> str
```

`encrypt` returns a text ciphertext safe for JSON, databases, URLs, and headers. `decrypt` accepts the text or binary form and returns text; it fails with `INVALID_INPUT` if the plaintext is not UTF-8 (use `decryptBytes`).

### encryptBytes / decryptBytes

Same, but returns the compact binary ciphertext and decrypts to bytes. Binary is about 25% smaller than text.

### encryptJSON / decryptJSON

```ts
PQC.encryptJSON(value: unknown, publicKey: string, options?): Promise<string>
PQC.decryptJSON<T = unknown>(ciphertext: Data, privateKey: string, options?): Promise<T>
```

Serializes with `JSON.stringify` (Python: `json.dumps`) and encrypts. `decryptJSON` does not validate the shape of the result; validate it as you would any input.

### encryptFile / decryptFile

```ts
PQC.encryptFile(source: string, destination: string, publicKey: string, options?): Promise<void>   // Node.js only
```
```python
PQC.encrypt_file(source, destination, public_key, context=None) -> int   # plaintext bytes
```

Streams with bounded memory (64 KiB chunks). The output is written to a temporary file and renamed into place, so `decryptFile` never leaves a partial or unauthenticated plaintext at `destination`. In browsers, use `encryptStream` or `encryptBytes`.

### encryptStream / decryptStream (JavaScript)

```ts
PQC.encryptStream(publicKey: string, options?): TransformStream<Data, Uint8Array>
PQC.decryptStream(privateKey: string, options?): TransformStream<Data, Uint8Array>
```

Web Streams for large data in browsers, workers, and Node.js:

```ts
await file.stream().pipeThrough(PQC.encryptStream(publicKey)).pipeTo(writable);
```

`decryptStream` emits each chunk after it authenticates. A truncated or modified stream errors before the end, but chunks already emitted were authentic up to that point. If you must not act on partial data, write to temporary storage and only use it once the stream completes.

### context

`context` is optional data that is authenticated but not stored in the ciphertext. Decryption needs the same value. Use it to bind a ciphertext to its purpose, for example `"invoices/v1"` or a user ID, so a ciphertext cannot be moved to a different place in your system and still decrypt. It is not a password.

## Signatures

### sign / verify

```ts
PQC.sign(message: Data, privateKey: string, options?: { context?: Data }): Promise<string>    // base64url
PQC.signBytes(message: Data, privateKey: string, options?): Promise<Uint8Array>                // raw
PQC.verify(message: Data, signature: Data, publicKey: string, options?): Promise<boolean>
```
```python
PQC.sign(message, private_key, context=None) -> str
PQC.sign_bytes(message, private_key, context=None) -> bytes
PQC.verify(message, signature, public_key, context=None) -> bool
```

Signatures are the standard FIPS 204 / FIPS 205 encodings, using the hedged (randomized) signing mode, so they verify in any conformant implementation that uses the same context. `verify` accepts base64url text or raw bytes and returns `false` for a wrong, malformed, or truncated signature. It throws only when the public key itself is unusable or is not a signing key. `context` is at most 255 bytes.

## Shared secrets (key establishment)

```ts
PQC.encapsulate(publicKey: string): Promise<{ sharedSecret: Uint8Array; ciphertext: Uint8Array }>
PQC.decapsulate(ciphertext: Data, privateKey: string): Promise<Uint8Array>
```
```python
PQC.encapsulate(public_key) -> tuple[bytes, bytes]   # (shared_secret, ciphertext)
PQC.decapsulate(ciphertext, private_key) -> bytes
```

The replacement for ECDH. The sender calls `encapsulate` with the recipient's public key, keeps the 32-byte `sharedSecret`, and sends `ciphertext`. The recipient calls `decapsulate` and gets the same secret. Never send or log the shared secret. Derive keys from it with `deriveKey` rather than using it directly in several places. See [migration/ecdh.md](migration/ecdh.md).

Decapsulating a modified ciphertext (ML-KEM or X-Wing) does not fail; it returns a different, unpredictable secret (implicit rejection, as FIPS 203 specifies). Your protocol detects this when the first authenticated message fails to decrypt.

## Symmetric helpers

```ts
PQC.deriveKey(secret: Data, options: { info: Data; salt?: Data; length?: number }): Promise<Uint8Array>   // HKDF-SHA256, default 32 bytes
PQC.symmetricEncrypt(data: Data, key: Data, options?: { aad?: Data }): Promise<Uint8Array>              // AES-256-GCM
PQC.symmetricDecrypt(ciphertext: Data, key: Data, options?: { aad?: Data }): Promise<Uint8Array>
PQC.randomBytes(length: number): Promise<Uint8Array>
```
```python
PQC.derive_key(secret, info, salt=None, length=32) -> bytes
PQC.symmetric_encrypt(data, key, aad=None) -> bytes
PQC.symmetric_decrypt(ciphertext, key, aad=None) -> bytes
PQC.random_bytes(length) -> bytes
```

`symmetricEncrypt` takes a 32-byte key and picks a random nonce for you. Because nonces are random, rotate a key before it has encrypted 2^32 messages.

## Other

- `PQC.algorithms()` lists every algorithm with its standard, security category, and sizes.
- `PQC.version` (Python, Kotlin, Swift) / the package version (JavaScript) / `pqckit::VERSION` (Rust) / `pqc_version()` (C).
- JavaScript: `ready()` loads the WebAssembly module ahead of time. Optional.

## Errors

| Code | Meaning |
| --- | --- |
| `UNSUPPORTED_ALGORITHM` | Unknown algorithm name, or a key or ciphertext for an algorithm this version does not know |
| `INVALID_KEY` | Not a pqckit key, corrupted, or fails validation |
| `WRONG_KEY_TYPE` | A private key where a public key was expected (or the reverse), or a signing key used for encryption (or the reverse) |
| `INVALID_CIPHERTEXT` | Not a pqckit ciphertext, or truncated |
| `UNSUPPORTED_VERSION` | Made by a newer, incompatible version of pqckit |
| `DECRYPTION_FAILED` | Wrong private key, wrong context, or the ciphertext was modified |
| `INVALID_INPUT` | A bad argument, for example a context longer than 255 bytes for a signature, or non-UTF-8 plaintext passed to `decrypt` |
| `RANDOM_FAILURE` | The operating system's random number generator failed |
| `IO_ERROR` | A file could not be read or written |
| `UNSUPPORTED_ENVIRONMENT` | JavaScript only: no WebAssembly or no `crypto.getRandomValues` |

C adds `PQC_ERR_NULL_POINTER` and `PQC_ERR_INTERNAL`. Error messages never contain keys, secrets, or plaintext. Do not show `DECRYPTION_FAILED` details to an attacker beyond the code; they are the same for every cause on purpose.

## Names in each language

| JavaScript | Python | Rust (`PQC::`) | Swift (`PQC.`) | Kotlin (`PQC.`) | C |
| --- | --- | --- | --- | --- | --- |
| `generateKeyPair` | `generate_key_pair` | `generate_key_pair[_with]` | `generateKeyPair` | `generateKeyPair` | `pqc_generate_key_pair` |
| `generateSigningKeyPair` | `generate_signing_key_pair` | `generate_signing_key_pair[_with]` | `generateSigningKeyPair` | `generateSigningKeyPair` | `pqc_generate_signing_key_pair` |
| `encrypt` / `decrypt` | `encrypt` / `decrypt` | `encrypt` / `decrypt` | `encrypt` / `decrypt` | `encrypt` / `decrypt` | `pqc_encrypt(as_text=1)` / `pqc_decrypt` |
| `encryptBytes` / `decryptBytes` | `encrypt_bytes` / `decrypt_bytes` | `encrypt_bytes` / `decrypt_bytes` | `encryptBytes` / `decryptBytes` | `encryptBytes` / `decryptBytes` | `pqc_encrypt(as_text=0)` |
| `encryptJSON` / `decryptJSON` | `encrypt_json` / `decrypt_json` | `encrypt_json` / `decrypt_json` | `encryptJSON` / `decryptJSON` | | |
| `encryptFile` / `decryptFile` | `encrypt_file` / `decrypt_file` | `encrypt_file` / `decrypt_file` | `encryptFile` / `decryptFile` | `encryptFile` / `decryptFile` | `pqc_encrypt_file` / `pqc_decrypt_file` |
| `sign` / `verify` | `sign` / `verify` | `sign` / `verify` | `sign` / `verify` | `sign` / `verify` | `pqc_sign` / `pqc_verify` |
| `encapsulate` / `decapsulate` | `encapsulate` / `decapsulate` | `encapsulate` / `decapsulate` | `encapsulate` / `decapsulate` | `encapsulate` / `decapsulate` | `pqc_encapsulate` / `pqc_decapsulate` |
| `deriveKey` | `derive_key` | `pqckit::derive_key` | `deriveKey` | `deriveKey` | `pqc_derive_key` |
| `symmetricEncrypt` | `symmetric_encrypt` | `pqckit::symmetric_encrypt` | `symmetricEncrypt` | `symmetricEncrypt` | `pqc_symmetric_encrypt` |
| `importKey` / `exportKey` | `import_key` / `export_key` | `PublicKey::from_*` / `to_*` | `importKey` / `exportKey` | `importKey` / `exportKey` | `pqc_import_key` / `pqc_export_key` |

In Rust, the `PQC` facade covers the defaults. Functions with an explicit `context` argument and the streaming `Encryptor` / `Decryptor` are at the crate root: `pqckit::encrypt(data, &public_key, context)`, `pqckit::sign(message, &private_key, context)`, and so on. Swift and Kotlin take `context` as a parameter on each method.
