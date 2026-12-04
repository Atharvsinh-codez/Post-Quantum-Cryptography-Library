# Wire formats

Everything pqckit produces is versioned and self-describing, so a key or ciphertext says what it is and future versions can keep reading old data. All bindings produce and accept exactly the same bytes.

Byte strings below use `|` for concatenation. Multi-byte integers do not occur in headers.

## Keys

```
binary:  "PQK" | version (0x01) | kind | algorithm id | raw key
text:    "pqpk_" | base64url(binary)      public keys
         "pqsk_" | base64url(binary)      private keys
```

- `kind`: `0x01` public, `0x02` private.
- `base64url` is RFC 4648 section 5 without padding. Surrounding whitespace is ignored on input.
- `raw key` is the standard encoding:

| Algorithm | Id | Public raw key | Private raw key |
| --- | --- | --- | --- |
| ML-KEM-768 | `0x01` | FIPS 203 encapsulation key (1184 B) | seed `d \|\| z` (64 B) |
| ML-KEM-1024 | `0x02` | FIPS 203 encapsulation key (1568 B) | seed `d \|\| z` (64 B) |
| X-Wing | `0x10` | X-Wing public key (1216 B) | X-Wing seed (32 B) |
| ML-DSA-44 / 65 / 87 | `0x21` / `0x22` / `0x23` | FIPS 204 public key | seed `xi` (32 B) |
| SLH-DSA-SHA2-128s, -128f, -192s, -192f, -256s, -256f | `0x40` - `0x45` | FIPS 205 public key | FIPS 205 private key |
| SLH-DSA-SHAKE-128s, -128f, -192s, -192f, -256s, -256f | `0x48` - `0x4d` | FIPS 205 public key | FIPS 205 private key |

Private keys are stored as seeds because seeds are small and the expanded keys are derived from them deterministically (FIPS 203 section 7.1 and FIPS 204 section 6.1 allow storing the seed). Use `exportKey(key, "raw")` to get these bytes for another library, and `importKey(raw, { format: "raw", type, algorithm })` to bring them back.

Fingerprint: lowercase hex SHA-256 of the public raw key's container (`"PQK" | 0x01 | 0x01 | id | raw`). Both halves of a key pair have the same fingerprint.

## Public-key ciphertexts

```
binary:  "PQC" | version (0x01) | KEM id | KEM ciphertext | chunk_1 | ... | chunk_n
text:    "pqct_" | base64url(binary)
```

Construction (HPKE, RFC 9180, base mode):

| Parameter | Value |
| --- | --- |
| KEM | ML-KEM-768 (HPKE id `0x0041`), ML-KEM-1024 (`0x0042`), or X-Wing (`0x647a`), as in draft-ietf-hpke-pq |
| KDF | HKDF-SHA256 (`0x0001`) |
| AEAD | AES-256-GCM (`0x0002`) |
| `info` | `"pqckit/v1/encrypt" | 0x00 | context` |

The plaintext is split into chunks of 64 KiB (65536 bytes); the last chunk may be shorter, and an empty plaintext produces one empty final chunk. Each chunk is sealed with the same HPKE context, in order, so nonces come from the HPKE sequence counter. The AAD of each chunk is one byte: `0x00` for every chunk except the last, `0x01` for the last. Each sealed chunk is the chunk plus a 16-byte tag; every chunk except the last is exactly 65552 bytes.

What this guarantees:

- Modifying, reordering, duplicating, or removing chunks fails authentication.
- Truncation at a chunk boundary fails, because the new last chunk was sealed with AAD `0x00`.
- A ciphertext decrypts only with the same `context`, which is not stored.

The KEM id byte in the header is pqckit's algorithm id from the key table, not the HPKE id.

## Signatures

Signatures are the raw FIPS 204 or FIPS 205 encodings, with no wrapper. `sign` returns them as unpadded base64url text; `signBytes` returns the bytes. pqckit signs with the "pure" (not pre-hash) variants and the optional context string defined in the standards (at most 255 bytes, default empty), using hedged randomness. Any conformant FIPS 204/205 verifier with the same context verifies them; the test suite checks this against `@noble/post-quantum`.

## Shared-secret ciphertexts

`encapsulate` returns the bare KEM ciphertext (1088 B for ML-KEM-768, 1568 B for ML-KEM-1024, 1120 B for X-Wing) and a 32-byte shared secret, exactly as FIPS 203 or the X-Wing draft define them.

## Symmetric ciphertexts

```
"PQS" | version (0x01) | nonce (12 B, random) | AES-256-GCM ciphertext and 16-byte tag
```

The caller's `aad` is passed to AES-GCM as additional data and not stored.

## Versioning

Version `0x01` is the only version so far. A future format change will increment it. Newer releases will keep decrypting version 1 data. An older release that sees an unknown version fails with `UNSUPPORTED_VERSION` rather than guessing.
