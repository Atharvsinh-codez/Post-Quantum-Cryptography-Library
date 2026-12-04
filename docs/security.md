# Security model and limitations

This page says what pqckit protects, what it does not, and what is still immature. Read it before you depend on pqckit.

## Status

- Version 0.1.0. No independent security audit has been done.
- pqckit's own code is the composition layer (formats, chunking, bindings). The cryptographic algorithms come from [RustCrypto](https://github.com/RustCrypto) and [`hpke`](https://github.com/rozbb/rust-hpke). The `ml-dsa` (0.1) and `slh-dsa` (0.2) crates are pre-1.0 and have not been independently audited either. `ml-kem` (used through `hpke`) is also pre-1.0.
- pqckit is not FIPS 140-3 validated, and none of its dependencies are. If you need a validated module, use one (for example AWS-LC or OpenSSL 3.5 with its FIPS provider once validated) and treat pqckit's formats as a reference.

## What is tested

- NIST ACVP test vectors for ML-KEM key generation, ML-DSA key generation and signature verification, and SLH-DSA key generation and signature verification (`core/tests/nist_vectors.rs`). Signing is hedged (randomized), so it is checked by verifying its output, both with pqckit and with an independent implementation, rather than against fixed vectors. ML-KEM encapsulation and decapsulation are checked by round trips and against `@noble/post-quantum`.
- Interoperability with an independent implementation (`@noble/post-quantum`) for ML-KEM, X-Wing, ML-DSA, and SLH-DSA.
- Cross-language tests: keys, ciphertexts, and signatures produced by JavaScript, Python, and the Rust CLI are accepted by every other binding.
- Rejection of tampered, truncated, reordered, and wrong-context ciphertexts, wrong key types, and malformed input in every binding.

## Guarantees

When used as documented:

- **Confidentiality.** Only the holder of the private key can read data encrypted with `encrypt`, including against an adversary with a large quantum computer, assuming ML-KEM is secure. With X-Wing, confidentiality holds if either ML-KEM or X25519 is secure.
- **Integrity.** Any change to a ciphertext, including truncation or reordering of chunks, makes decryption fail. `decryptFile` never writes unauthenticated plaintext to the destination.
- **Signature unforgeability.** Without the private key, nobody can produce a signature that `verify` accepts for a new message, assuming ML-DSA or SLH-DSA is secure.
- **Domain separation.** A ciphertext or signature made with one `context` does not decrypt or verify with another.
- **No secrets in errors.** Error messages and `toString`/`repr`/`description` of key pairs never contain private keys, shared secrets, or plaintext.

## Not provided

- **Sender authentication.** `encrypt` is anonymous: anyone with the public key can create a valid ciphertext. If the recipient needs to know who sent it, sign the plaintext (or the ciphertext) with the sender's signing key and verify it.
- **Forward secrecy.** If a long-term private key leaks, every ciphertext encrypted to it can be decrypted. For sessions, use `encapsulate` with a fresh key pair per session and delete it afterwards.
- **Replay protection.** A valid ciphertext or signature can be submitted twice. Include a timestamp or nonce in the message and check it.
- **Metadata hiding.** Ciphertext length reveals the exact plaintext length; there is no padding. Pad the plaintext yourself if length is sensitive.
- **Transport security.** pqckit is not TLS. See [migration/tls.md](migration/tls.md).
- **Key storage.** pqckit gives you key strings; storing them safely is your job. See [key-management.md](key-management.md).

## Side channels

- The RustCrypto implementations aim to be constant-time with respect to secret data, and pqckit compares secrets only through them. This has not been independently verified for these crates.
- In WebAssembly, the JavaScript engine compiles the code; constant-time behavior depends on the engine. Treat the browser build as suitable for protecting data in transit and at rest, not for environments where an attacker can run precise timing measurements on the same machine.
- ML-DSA and SLH-DSA signing is hedged (uses fresh randomness), which reduces the risk from fault and side-channel attacks on deterministic signing.

## Memory

- The Rust core wipes private keys, seeds, shared secrets, and intermediate plaintext buffers when they are dropped (`zeroize`). The C ABI wipes output buffers in `pqc_buffer_free`.
- JavaScript, Python, Kotlin, and Swift strings and byte arrays are managed by their runtimes and cannot be reliably wiped. Keys you hold in those languages remain in memory until garbage collected and may be swapped to disk. Keep private keys in the smallest number of places, and prefer holding them in the Rust side of a Tauri app or on a server.

## Randomness

All randomness comes from the operating system through `getrandom` (`getrandom(2)`, `SecRandomCopyBytes`, `BCryptGenRandom`, or `crypto.getRandomValues` in WebAssembly). If it fails, operations fail with `RANDOM_FAILURE`; pqckit never falls back to a weaker source.

## Reporting vulnerabilities

See [SECURITY.md](../SECURITY.md).
