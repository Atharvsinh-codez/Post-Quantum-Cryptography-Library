# Migrating from ECDSA and EdDSA

## Signing and verifying

Before (Node.js, Ed25519):

```js
import { generateKeyPairSync, sign, verify } from "node:crypto";
const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const signature = sign(null, Buffer.from(message), privateKey);
const ok = verify(null, Buffer.from(message), publicKey, signature);
```

After:

```js
import { PQC } from "@pqckit/core";
const signer = await PQC.generateSigningKeyPair();                   // ML-DSA-65
const signature = await PQC.sign(message, signer.privateKey);         // base64url
const ok = await PQC.verify(message, signature, signer.publicKey);    // true / false
```

Python (`cryptography`):

```python
# Before
signature = ed25519_private_key.sign(message)
ed25519_public_key.verify(signature, message)   # raises InvalidSignature
# After
from pqckit import PQC
public_key, private_key = PQC.generate_signing_key_pair()
signature = PQC.sign(message, private_key)
if not PQC.verify(message, signature, public_key):
    raise ValueError("bad signature")
```

## Things that change

- **Size.** An ML-DSA-65 signature is 3309 bytes (4412 characters as text) instead of 64. Public keys are 1952 bytes. Check limits on headers, cookies, QR codes, and database columns. ML-DSA-44 (2420 bytes) is smaller if category 2 is acceptable.
- **Randomized signatures.** pqckit uses hedged signing, so the same message gives different signatures. Do not use signatures as identifiers or cache keys, and do not compare signatures for equality; call `verify`.
- **Context.** ML-DSA supports a context string (up to 255 bytes). Use it to separate purposes: `PQC.sign(message, key, { context: "invoice/v1" })`. Verification must use the same context.
- **No pre-hashing needed.** Pass the whole message. For very large files, sign a SHA-256 or SHA-512 digest of the file and include the algorithm name in what you sign.

## Choosing a parameter set

- Default **ML-DSA-65** for most applications.
- **SLH-DSA-SHA2-128s** for keys that must last decades (firmware, release signing, root of trust). Signatures are 7856 bytes and signing takes about 150 ms, but security rests only on hash functions.

## Hybrid signatures

Some policies require a classical signature alongside the post-quantum one during the transition. pqckit has no composite format yet (the IETF formats are drafts), but the pattern is simple:

```js
const message = canonicalBytes(payload);
const bundle = {
  ed25519: base64url(sign(null, message, ed25519PrivateKey)),
  mldsa: await PQC.sign(message, mldsaPrivateKey, { context: "myapp/v1" }),
};

// Verify: require BOTH
const ok =
  verify(null, message, ed25519PublicKey, fromBase64url(bundle.ed25519)) &&
  (await PQC.verify(message, bundle.mldsa, mldsaPublicKey, { context: "myapp/v1" }));
```

Sign the exact same bytes with both keys and reject if either check fails. Never accept "either one".

## Certificates and the Web PKI

Public certificate authorities do not issue ML-DSA certificates for websites yet, and browsers do not accept them. Keep your TLS certificates as they are; turn on post-quantum key exchange instead ([tls.md](tls.md)). For private PKI (internal mTLS, device identity), OpenSSL 3.5 and later can create ML-DSA certificates, but check that every client in your fleet supports them before switching.
