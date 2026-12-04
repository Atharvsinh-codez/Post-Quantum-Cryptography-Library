# Migrating from ECDH and X25519

## The difference: a KEM is not Diffie-Hellman

With ECDH, both parties combine their private key with the other's public key and arrive at the same secret. A KEM (ML-KEM) works in one direction:

1. The **recipient** has a key pair and publishes the public key.
2. The **sender** calls `encapsulate(recipientPublicKey)` and gets a `sharedSecret` and a `ciphertext`.
3. The sender sends `ciphertext`. The recipient calls `decapsulate(ciphertext, privateKey)` and gets the same `sharedSecret`.

There is no "static-static" mode: you cannot compute a shared secret from two public keys without sending a message.

## Ephemeral key exchange (sessions, WebSockets, custom protocols)

Before (Web Crypto ECDH):

```js
const shared = await crypto.subtle.deriveBits({ name: "ECDH", public: peerPublicKey }, myPrivateKey, 256);
```

After:

```js
import { PQC } from "@pqckit/core";

// Server (recipient): a key pair per session, or a long-term key pair
const server = await PQC.generateKeyPair();
// ... send server.publicKey to the client ...

// Client (sender)
const { sharedSecret, ciphertext } = await PQC.encapsulate(server.publicKey);
// ... send ciphertext to the server ...

// Server
const secret = await PQC.decapsulate(ciphertext, server.privateKey);

// Both sides derive their keys from the secret, never use it directly
const key = await PQC.deriveKey(secret, { info: "myapp v1 session", length: 32 });
const sealed = await PQC.symmetricEncrypt("hello", key);
```

For forward secrecy, use a fresh key pair per session and discard the private key when the session ends.

## Authentication

Plain ECDH and plain ML-KEM are both unauthenticated. An attacker in the middle can substitute public keys. Authenticate the exchange as you did before, for example:

- Sign the server's ephemeral public key with a long-term ML-DSA key the client already trusts (`PQC.sign(server.publicKey, signingKey)`), and have the client verify it before encapsulating.
- Or use a long-term ML-KEM key that the client has pinned (by fingerprint).

## Mutual (two-way) exchanges

If both parties need to contribute (like X3DH or Noise patterns), each side encapsulates to the other and you combine both secrets:

```js
const key = await PQC.deriveKey(concat(secretFromA, secretFromB), { info: "myapp v1 mutual" });
```

Use a reviewed protocol if you can. Signal's PQXDH and the PQ Noise patterns are examples.

## ECIES / sealed boxes (libsodium `crypto_box_seal`)

Use `PQC.encrypt` directly. It is the post-quantum equivalent of a sealed box: anonymous sender, authenticated encryption, any message size.

```js
// Before: sodium.crypto_box_seal(message, recipientPublicKey)
const sealed = await PQC.encrypt(message, recipientPublicKey);
```

## Hybrid

To keep X25519 in the mix, generate X-Wing keys: `PQC.generateKeyPair({ algorithm: "X-Wing" })`. `encapsulate`, `decapsulate`, `encrypt`, and `decrypt` work the same way.
