# Migrating from RSA

RSA is used for two different things. Both have a pqckit replacement.

## RSA encryption (RSA-OAEP, hybrid RSA + AES)

Before (Node.js):

```js
import { publicEncrypt, privateDecrypt, constants } from "node:crypto";

const encrypted = publicEncrypt({ key: rsaPublicPem, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" }, Buffer.from(secret));
const decrypted = privateDecrypt({ key: rsaPrivatePem, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" }, encrypted);
```

After:

```js
import { PQC } from "@pqckit/core";

const { publicKey, privateKey } = await PQC.generateKeyPair();
const encrypted = await PQC.encrypt(secret, publicKey);
const decrypted = await PQC.decrypt(encrypted, privateKey);
```

Differences:

- **No size limit.** RSA-OAEP can only encrypt about 190 bytes with a 2048-bit key, so code usually wraps an AES key. pqckit handles any size (it is HPKE with AES-256-GCM inside), so delete the manual AES wrapping.
- **Randomized and authenticated.** Every ciphertext is different, and any modification is detected (`DECRYPTION_FAILED`). Remove any separate MAC you added.
- **Keys are strings, not PEM.** Store `pqpk_...` and `pqsk_...` where you stored PEM. There is no PEM or X.509 encoding for pqckit keys; if you need interoperability with another ML-KEM library, use `exportKey(key, "raw")`.
- **Bind to purpose.** Where you used the OAEP label, use `{ context: "..." }`.

Python (`cryptography`):

```python
# Before
ciphertext = public_key.encrypt(data, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
# After
from pqckit import PQC
ciphertext = PQC.encrypt_bytes(data, public_key)   # public_key is a "pqpk_..." string
plaintext = PQC.decrypt_bytes(ciphertext, private_key)
```

## RSA signatures (RSA-PSS, PKCS#1 v1.5)

Before:

```js
import { sign, verify } from "node:crypto";
const signature = sign("sha256", Buffer.from(message), rsaPrivatePem);
const ok = verify("sha256", Buffer.from(message), rsaPublicPem, signature);
```

After:

```js
const signer = await PQC.generateSigningKeyPair();          // ML-DSA-65
const signature = await PQC.sign(message, signer.privateKey); // base64url text
const ok = await PQC.verify(message, signature, signer.publicKey);
```

No hash choice is needed; ML-DSA hashes internally. `verify` returns `false` instead of throwing for a bad signature.

## JWTs signed with RS256

There is no registered JOSE algorithm identifier for ML-DSA in common JWT libraries yet (IETF drafts exist). Options:

- Keep JWTs for short-lived sessions (an attacker needs a quantum computer *now* to forge them), and move long-lived signed data first.
- For internal services, sign the token payload with `PQC.sign` and put the signature in your own format, for example `base64url(payload) + "." + signature`, verifying with `PQC.verify`. Include an expiry in the payload.

## Rollout

Keep RSA decryption for existing data, encrypt new data with pqckit, and tell them apart by the `pqct_` prefix. See [README.md](README.md#a-safe-rollout).
