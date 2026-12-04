# Algorithms

pqckit supports the NIST post-quantum standards and one hybrid. The defaults are right for almost everyone; change them only for a specific reason listed below.

## Encryption and key establishment

| Algorithm | Standard | NIST category | Public key | Private key (stored) | KEM ciphertext |
| --- | --- | --- | --- | --- | --- |
| **ML-KEM-768** (default) | FIPS 203 | 3 | 1184 B | 64 B seed | 1088 B |
| ML-KEM-1024 | FIPS 203 | 5 | 1568 B | 64 B seed | 1568 B |
| X-Wing | draft-connolly-cfrg-xwing-kem | 3 | 1216 B | 32 B seed | 1120 B |

Sizes are the raw standard encodings. The text forms (`pqpk_...`) add a 6-byte header and base64url: an ML-KEM-768 public key is 1592 characters, a private key 99 characters.

**ML-KEM-768** is the default. It is the parameter set recommended by NIST and used by the hybrid key exchange that browsers and TLS libraries deploy. Category 3 is roughly comparable to AES-192.

**ML-KEM-1024** is for policies that require category 5 (for example the NSA CNSA 2.0 suite requires ML-KEM-1024 for national security systems). It costs about 30% more bandwidth.

**X-Wing** combines X25519 with ML-KEM-768. It stays secure if either one holds, so it protects you if a flaw is found in ML-KEM or its implementation, at the cost of 32 more bytes. Choose it if your security policy asks for hybrid key establishment (several European agencies, including BSI and ANSSI, recommend hybrids during the transition). X-Wing is an IETF draft; pqckit pins the version implemented by the `hpke` crate and will keep decrypting existing ciphertexts if a later draft changes.

### Encrypted message overhead

`encryptBytes` output = 5-byte header + KEM ciphertext + 16 bytes per started 64 KiB of plaintext (at least one chunk).

| Algorithm | Empty message | 13 bytes | 1 MiB |
| --- | --- | --- | --- |
| ML-KEM-768 | 1109 B | 1122 B | 1 MiB + 1349 B |
| ML-KEM-1024 | 1589 B | 1602 B | 1 MiB + 1829 B |
| X-Wing | 1141 B | 1154 B | 1 MiB + 1381 B |

The text form (`encrypt`) is base64url: about 4/3 of the binary size plus 5 characters.

## Signatures

| Algorithm | Standard | NIST category | Public key | Private key (stored) | Signature |
| --- | --- | --- | --- | --- | --- |
| ML-DSA-44 | FIPS 204 | 2 | 1312 B | 32 B seed | 2420 B |
| **ML-DSA-65** (default) | FIPS 204 | 3 | 1952 B | 32 B seed | 3309 B |
| ML-DSA-87 | FIPS 204 | 5 | 2592 B | 32 B seed | 4627 B |
| SLH-DSA-SHA2-128s / SHAKE-128s | FIPS 205 | 1 | 32 B | 64 B | 7856 B |
| SLH-DSA-SHA2-128f / SHAKE-128f | FIPS 205 | 1 | 32 B | 64 B | 17088 B |
| SLH-DSA-SHA2-192s / SHAKE-192s | FIPS 205 | 3 | 48 B | 96 B | 16224 B |
| SLH-DSA-SHA2-192f / SHAKE-192f | FIPS 205 | 3 | 48 B | 96 B | 35664 B |
| SLH-DSA-SHA2-256s / SHAKE-256s | FIPS 205 | 5 | 64 B | 128 B | 29792 B |
| SLH-DSA-SHA2-256f / SHAKE-256f | FIPS 205 | 5 | 64 B | 128 B | 49856 B |

**ML-DSA-65** is the default: fast signing and verification, moderate sizes.

**ML-DSA-44** saves about 1 KB per signature where category 2 is acceptable. **ML-DSA-87** is for category 5 policies (CNSA 2.0).

**SLH-DSA** relies only on hash functions, the most conservative assumption available. Signatures are large and signing is slow: natively, about 150 ms for `SLH-DSA-SHA2-128s` and up to 1 s for the `256s` sets, several times longer in WebAssembly. The `f` ("fast") variants sign in a few milliseconds but produce larger signatures. ML-DSA-65 signs in about 1 ms. Use it for long-lived roots of trust: firmware signing keys, root certificates, release signing, where you sign rarely and want the strongest assurance. SHA2 and SHAKE variants are equally secure; pick SHA2 if you need FIPS 140 modules that only accelerate SHA-2, SHAKE otherwise.

Signing is hedged: it mixes fresh randomness with the key, as FIPS 204 and FIPS 205 recommend, which protects against fault and side-channel attacks that exploit deterministic signing. Signatures are therefore different each time and still verify with any conformant implementation.

## Symmetric primitives

| Use | Algorithm |
| --- | --- |
| Authenticated encryption | AES-256-GCM (96-bit random nonce in `symmetricEncrypt`; counter nonces inside HPKE) |
| Key derivation | HKDF-SHA256 |
| Hashing (fingerprints) | SHA-256 |

256-bit symmetric keys keep a comfortable margin against Grover's algorithm.

## Choosing

| You need | Use |
| --- | --- |
| Encrypt data for someone | Default (`generateKeyPair()`) |
| Policy says "hybrid" | `generateKeyPair({ algorithm: "X-Wing" })` |
| Policy says CNSA 2.0 / category 5 | `ML-KEM-1024` and `ML-DSA-87` |
| Sign API responses, tokens, documents | Default (`generateSigningKeyPair()`) |
| Sign firmware or releases with a key that lives for decades | `SLH-DSA-SHA2-128s` (or `-256s` for category 5) |
| Smallest signatures | `ML-DSA-44` |

## Not included, on purpose

- **Classical-only algorithms** (RSA, ECDH, ECDSA, Ed25519). They are what you are migrating away from. X-Wing includes X25519 for hybrid encryption.
- **FN-DSA (Falcon, FIPS 206)**: not yet final. It will be considered when the standard is published and a reviewed implementation exists.
- **HQC**: selected by NIST in 2025 as a backup KEM; no standard yet.
- **Composite or hybrid signatures**: the IETF formats are still drafts. You can sign with both a classical key and ML-DSA and require both to verify; see [migration/ecdsa-eddsa.md](migration/ecdsa-eddsa.md).
