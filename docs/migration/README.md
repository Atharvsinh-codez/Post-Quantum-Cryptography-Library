# Migrating to post-quantum cryptography

## What to migrate first

1. **Key establishment and encryption of long-lived secrets.** Anything recorded today can be decrypted once a large quantum computer exists ("harvest now, decrypt later"). Migrate RSA encryption, ECDH, and ECIES first: [from RSA](rsa.md), [from ECDH/X25519](ecdh.md).
2. **Transport.** Turn on hybrid post-quantum key exchange in TLS. This is usually a configuration change, not a code change: [TLS vs. application-layer encryption](tls.md).
3. **Signatures.** A forged signature only matters once an attacker has a quantum computer, so this is less urgent, but long-lived roots of trust (firmware, release signing, root CAs) take years to replace: [from ECDSA/EdDSA](ecdsa-eddsa.md).

## Inventory

Search your code for the classical primitives:

| Look for | Replace with |
| --- | --- |
| `RSA-OAEP`, `publicEncrypt`, `PKCS1_OAEP`, `rsa.EncryptOAEP` | `PQC.encrypt` |
| `ECDH`, `X25519`, `diffieHellman`, `deriveBits`, ECIES, libsodium `crypto_box` / `crypto_box_seal` | `PQC.encapsulate` + `deriveKey`, or `PQC.encrypt` |
| `RSA-PSS`, `RSASSA-PKCS1-v1_5`, `ECDSA`, `Ed25519`, `crypto.sign`, `jws`, `jsonwebtoken` with RS/ES/EdDSA | `PQC.sign` / `PQC.verify` |
| AES-128 | AES-256 (pqckit uses AES-256-GCM everywhere) |
| SHA-1, MD5 | SHA-256 or better (unrelated to quantum, but fix it while you are there) |

AES-256, SHA-256, SHA-384, HMAC, and HKDF are not broken by quantum computers and do not need to change.

## A safe rollout

1. **Version your data.** pqckit ciphertexts and keys are self-describing (`pqct_`, `pqpk_`, `pqsk_`), so you can store them in the same columns as old values and tell them apart by prefix.
2. **Write new, read both.** Encrypt or sign all new data with pqckit. Keep the old code path for decrypting or verifying existing data.
3. **Re-encrypt.** Re-encrypt stored data in the background, or let it expire naturally.
4. **Remove the old path** when no old data remains.
5. **Watch sizes.** Post-quantum keys, ciphertexts, and signatures are larger (see the table below). Check database column sizes, HTTP header limits (about 8 KB in many servers), cookie limits (4 KB), JWT size, QR codes, and MTU-sensitive UDP protocols.

| | Classical | pqckit default |
| --- | --- | --- |
| Encryption public key | RSA-2048: 256 B; X25519: 32 B | ML-KEM-768: 1184 B |
| Encryption overhead | RSA-2048 OAEP: 256 B | 1109 B |
| Signature | Ed25519: 64 B; ECDSA P-256: 64-72 B; RSA-2048: 256 B | ML-DSA-65: 3309 B |
| Signing public key | Ed25519: 32 B | ML-DSA-65: 1952 B |

## Hybrid or pure post-quantum?

- For encryption, **X-Wing** (X25519 + ML-KEM-768) is a drop-in choice if your policy prefers hybrids: `generateKeyPair({ algorithm: "X-Wing" })`. It costs 32 bytes more than ML-KEM-768.
- For signatures, pqckit does not define a composite format yet. If you need hybrid signatures, sign with both your existing key and ML-DSA and require both to verify. See [ecdsa-eddsa.md](ecdsa-eddsa.md#hybrid-signatures).
- NIST, NSA (CNSA 2.0), and the UK NCSC accept pure ML-KEM and ML-DSA. BSI (Germany) and ANSSI (France) recommend hybrids during the transition.
