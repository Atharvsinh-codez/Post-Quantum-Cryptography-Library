# pqckit

Post-quantum cryptography for Rust with a small, secure-by-default API: ML-KEM (FIPS 203), ML-DSA (FIPS 204), and SLH-DSA (FIPS 205), with HPKE (RFC 9180) and AES-256-GCM. Includes the `pqckit` command-line tool.

```toml
[dependencies]
pqckit = "0.1"
```

```rust
use pqckit::PQC;

let keys = PQC::generate_key_pair()?;                         // ML-KEM-768
let encrypted = PQC::encrypt("Hello, World!", &keys.public_key)?;
let decrypted = PQC::decrypt(&encrypted, &keys.private_key)?;

let signer = PQC::generate_signing_key_pair()?;               // ML-DSA-65
let signature = PQC::sign("message", &signer.private_key)?;
assert!(PQC::verify("message", &signature, &signer.public_key)?);
# Ok::<(), pqckit::Error>(())
```

- `PQC` covers the defaults. The crate root re-exports everything else from `pqckit-core`: explicit `context` arguments (`pqckit::encrypt(data, &key, context)`), the streaming `Encryptor` / `Decryptor`, file helpers in `pqckit::io`, `encapsulate` / `decapsulate`, `derive_key`, and `symmetric_encrypt`.
- `PublicKey` implements `Display` and `FromStr` for its text form (`pqpk_...`). `PrivateKey` implements `FromStr`; its text form is only available through `to_text()`, which returns a zeroizing string. Its `Debug` output is redacted, and its bytes are wiped on drop.
- Feature `json` (default): `PQC::encrypt_json` and `PQC::decrypt_json` with serde.
- `#![forbid(unsafe_code)]`. MSRV 1.89.

## CLI

```sh
cargo install pqckit
pqckit keygen --public alice.pub --private alice.key
pqckit encrypt --key alice.pub --in secret.txt --out secret.txt.pqc
pqckit decrypt --key alice.key --in secret.txt.pqc
pqckit keygen --algorithm signing --public signer.pub --private signer.key
pqckit sign --key signer.key --in release.tar.gz --out release.sig
pqckit verify --key signer.pub --signature release.sig --in release.tar.gz
pqckit inspect alice.pub
pqckit algorithms
```

Documentation: <https://github.com/Atharvsinh-codez/Post-Quantum-Cryptography-Library>. Version 0.1.0 has not been independently audited; see `docs/security.md`.

License: Apache-2.0.
