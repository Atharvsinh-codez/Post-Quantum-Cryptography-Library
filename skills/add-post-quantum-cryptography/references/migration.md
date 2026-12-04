# Migrating existing cryptography

Migrate in this order: (1) encryption and key exchange of long-lived data ("harvest now, decrypt later"), (2) TLS key exchange (configuration), (3) signatures, starting with long-lived roots of trust.

## Inventory

| Search for | Replace with |
| --- | --- |
| `RSA-OAEP`, `publicEncrypt`, `PKCS1_OAEP`, `rsa.EncryptOAEP` | `PQC.encrypt` / `PQC.decrypt` |
| `ECDH`, `X25519`, `diffieHellman`, `deriveBits`, ECIES, libsodium `crypto_box_seal` | `PQC.encapsulate` + `deriveKey`, or `PQC.encrypt` |
| `RSA-PSS`, `RSASSA-PKCS1-v1_5`, `ECDSA`, `Ed25519`, `crypto.sign`, JWT `RS256` / `ES256` / `EdDSA` | `PQC.sign` / `PQC.verify` |
| AES-128 | AES-256 (`symmetricEncrypt`) |

AES-256, SHA-256/384/512, HMAC, and HKDF are fine against quantum computers; leave them.

## Rollout rules

1. **Write new, read both.** Encrypt and sign new data with pqckit. Keep the old code path to read existing data. Tell values apart by prefix (`pqct_`, `pqpk_`, `pqsk_`).
2. **Re-encrypt** in the background or let old data expire, then delete the old path.
3. **Check sizes** before deploying: columns, HTTP headers (about 8 KB), cookies (4 KB), JWTs, QR codes.
4. **Do not break clients**: version API payloads (`{ "v": 2, "ciphertext": "pqct_..." }`) if old clients still send the old format.

## RSA encryption

```js
// Before
const encrypted = publicEncrypt({ key: rsaPublicPem, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" }, Buffer.from(secret));
// After
const encrypted = await PQC.encrypt(secret, publicKey, { context: "secrets/v1" });
const decrypted = await PQC.decrypt(encrypted, privateKey, { context: "secrets/v1" });
```

pqckit has no size limit and authenticates everything, so delete manual "RSA wraps an AES key" code and separate MACs. Map the OAEP label to `context`. There is no PEM form; keys are `pqpk_`/`pqsk_` strings (use `exportKey(key, "raw")` for other ML-KEM libraries).

## ECDH / X25519

A KEM is one-directional: the sender calls `encapsulate(recipientPublicKey)` → `{ sharedSecret, ciphertext }` and sends `ciphertext`; the recipient calls `decapsulate(ciphertext, privateKey)`. Derive keys with `deriveKey(secret, { info: "app v1 session" })`; never use the secret directly. Authenticate the exchange (sign the ephemeral public key with a pinned ML-DSA key, or pin the recipient's KEM key). For forward secrecy, use a fresh key pair per session. Sealed boxes (`crypto_box_seal`) become `PQC.encrypt`. For hybrid, use X-Wing keys.

## ECDSA / EdDSA / RSA signatures

```python
# Before
signature = ed25519_private_key.sign(message)
ed25519_public_key.verify(signature, message)
# After
signature = PQC.sign(message, private_key, context="webhooks/v1")
if not PQC.verify(message, signature, public_key, context="webhooks/v1"):
    raise ValueError("bad signature")
```

- `verify` returns `false` instead of throwing; check the result.
- Signatures are randomized: never compare them for equality or use them as IDs.
- ML-DSA-65 signatures are 3309 bytes instead of 64.
- Hybrid: sign the same bytes with the classical key and ML-DSA and require **both** to verify.

## JWTs

Common JWT libraries have no ML-DSA algorithm yet. Keep short-lived session JWTs as they are (forging needs a quantum computer at that time) and move long-lived signed data first. For internal services, sign `base64url(payload)` with `PQC.sign` and transmit `payload.signature`, with an expiry in the payload. Do not invent a JOSE `alg` value.

## TLS

pqckit does not replace TLS. Turn on the hybrid `X25519MLKEM768` group:

- nginx with OpenSSL 3.5+: `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`
- Go 1.24+, Caddy, Chrome/Edge 131+, Firefox 132+: on by default.
- Node.js built with OpenSSL 3.5+: `https.createServer({ key, cert, ecdhCurve: "X25519MLKEM768:X25519" }, app)`.
- Check: `openssl s_client -connect host:443 -groups X25519MLKEM768`.

Keep classical TLS certificates; public CAs do not issue ML-DSA certificates yet. Use pqckit on top of TLS for data at rest, data passing through CDNs or queues, end-to-end encryption, backups, and signatures that must remain verifiable after the connection closes.
