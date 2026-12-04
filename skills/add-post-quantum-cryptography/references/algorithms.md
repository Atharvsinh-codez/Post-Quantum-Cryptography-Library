# Choosing algorithms

The defaults are right for almost every application. Change them only for a reason below.

| Need | Use | Code (JavaScript) |
| --- | --- | --- |
| Encrypt data (default) | ML-KEM-768 (FIPS 203, category 3) | `PQC.generateKeyPair()` |
| Policy requires hybrid (BSI, ANSSI, "classical + PQ") | X-Wing (X25519 + ML-KEM-768) | `PQC.generateKeyPair({ algorithm: "X-Wing" })` |
| CNSA 2.0 / category 5 | ML-KEM-1024 + ML-DSA-87 | `{ algorithm: "ML-KEM-1024" }`, `{ algorithm: "ML-DSA-87" }` |
| Sign data (default) | ML-DSA-65 (FIPS 204, category 3) | `PQC.generateSigningKeyPair()` |
| Smallest PQ signature | ML-DSA-44 (2420 B) | `{ algorithm: "ML-DSA-44" }` |
| Long-lived root of trust (firmware, releases) | SLH-DSA-SHA2-128s (FIPS 205, hash-based) | `{ algorithm: "SLH-DSA-SHA2-128s" }` |

Python takes the same names: `PQC.generate_key_pair("X-Wing")`, `PQC.generate_signing_key_pair("ML-DSA-87")`.

## Sizes

| Algorithm | Public key | Private key (stored) | Ciphertext / signature |
| --- | --- | --- | --- |
| ML-KEM-768 | 1184 B | 64 B seed | 1088 B KEM ciphertext; 1109 B message overhead |
| ML-KEM-1024 | 1568 B | 64 B seed | 1568 B; 1589 B overhead |
| X-Wing | 1216 B | 32 B seed | 1120 B; 1141 B overhead |
| ML-DSA-44 | 1312 B | 32 B seed | 2420 B |
| ML-DSA-65 | 1952 B | 32 B seed | 3309 B |
| ML-DSA-87 | 2592 B | 32 B seed | 4627 B |
| SLH-DSA-SHA2-128s | 32 B | 64 B | 7856 B, signing about 150 ms natively |
| SLH-DSA-SHA2-128f | 32 B | 64 B | 17088 B, fast signing |

SLH-DSA sets: `SLH-DSA-{SHA2,SHAKE}-{128,192,256}{s,f}`. `s` = small signatures, slow signing; `f` = fast signing, large signatures. Signing in WebAssembly is several times slower than native, so avoid SLH-DSA `s` variants in browsers.

## Under the hood

- Encryption: HPKE (RFC 9180) base mode with the chosen KEM, HKDF-SHA256, AES-256-GCM, in 64 KiB authenticated chunks.
- Signatures: FIPS 204 / FIPS 205 standard encodings, hedged signing, optional context (at most 255 bytes). They verify in any conformant implementation that uses the same context.
- Implementations: RustCrypto `ml-kem`, `ml-dsa`, `slh-dsa`, `aes-gcm`, `hkdf`, `sha2`, and the `hpke` crate. Tested against NIST ACVP vectors. Not independently audited.

## Not available

RSA, ECDH, ECDSA, and Ed25519 alone (pqckit is for migrating away from them; X-Wing includes X25519), FN-DSA/Falcon (FIPS 206 not final), HQC, and composite signature formats (IETF drafts). For hybrid signatures, sign with both your classical key and ML-DSA and require both to verify.
