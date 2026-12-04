# pqckit for Python

Post-quantum encryption and signatures for Python 3.9+: ML-KEM (FIPS 203), ML-DSA (FIPS 204), and SLH-DSA (FIPS 205), implemented by a Rust core.

```sh
pip install pqckit
```

```python
from pqckit import PQC

public_key, private_key = PQC.generate_key_pair()            # ML-KEM-768
encrypted = PQC.encrypt("Hello, World!", public_key)          # "pqct_..."
print(PQC.decrypt(encrypted, private_key))

sign_public, sign_private = PQC.generate_signing_key_pair()  # ML-DSA-65
signature = PQC.sign("message", sign_private)
assert PQC.verify("message", signature, sign_public)
```

Keys, ciphertexts, and signatures are strings that interoperate with the JavaScript, Rust, Swift, Kotlin, and C bindings. Errors are `pqckit.PQCError` with a stable `.code`.

## API

| Method | Notes |
| --- | --- |
| `generate_key_pair(algorithm=None)` | `(public_key, private_key)`; ML-KEM-768, ML-KEM-1024, X-Wing |
| `generate_signing_key_pair(algorithm=None)` | ML-DSA-44/65/87, SLH-DSA |
| `encrypt(data, public_key, context=None)` / `decrypt(...)` | `str` in and out; data may be `str` or bytes |
| `encrypt_bytes` / `decrypt_bytes` | binary ciphertext / `bytes` |
| `encrypt_json` / `decrypt_json` | any JSON-serializable value |
| `encrypt_file(src, dest, public_key)` / `decrypt_file` | bounded memory; output only written if authentic |
| `sign(message, private_key, context=None)` / `sign_bytes` | base64url `str` / `bytes` |
| `verify(message, signature, public_key, context=None)` | `bool` |
| `encapsulate(public_key)` / `decapsulate(ciphertext, private_key)` | `(shared_secret, ciphertext)`; replaces ECDH |
| `derive_key(secret, info, salt=None, length=32)` | HKDF-SHA256 |
| `symmetric_encrypt(data, key, aad=None)` / `symmetric_decrypt` | AES-256-GCM |
| `export_key(key, format)` / `import_key(data, format=None, type=None, algorithm=None)` | `text`, `bytes`, `raw` |
| `get_public_key`, `inspect_key`, `random_bytes`, `algorithms` | |

Calls are synchronous. Encryption, decryption, signing, verification, and file operations release the GIL, so threads run them in parallel. In async frameworks (FastAPI, Starlette), use plain `def` endpoints or `await asyncio.to_thread(...)` for large payloads.

Full reference: [docs/api.md](https://github.com/Atharvsinh-codez/Post-Quantum-Cryptography-Library/blob/main/docs/api.md). Framework examples (FastAPI, Django, Flask): [examples](https://github.com/Atharvsinh-codez/Post-Quantum-Cryptography-Library/tree/main/examples).

## Security

Version 0.1.0 has not been independently audited. See [docs/security.md](https://github.com/Atharvsinh-codez/Post-Quantum-Cryptography-Library/blob/main/docs/security.md).

## Building from source

```sh
pip install maturin
maturin develop        # or: pip install .
pytest tests
```

License: Apache-2.0.
