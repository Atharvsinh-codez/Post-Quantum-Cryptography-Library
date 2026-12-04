# Key management

pqckit keys are strings, so you can store them with the tools you already use. The rules are the same as for any private key.

## Rules

1. **Private keys (`pqsk_...`) are secrets.** Never commit them, log them, send them to the browser, put them in URLs, or include them in error reports. Public keys (`pqpk_...`) can be shared freely.
2. **Separate keys by purpose.** Encryption and signing keys are different types; pqckit refuses to mix them (`WRONG_KEY_TYPE`). Also use different keys for different applications or tenants.
3. **Pin public keys.** When a client receives a server's public key, compare its fingerprint (`inspectKey(key).fingerprint`) with a known value, or ship the public key inside the client. Otherwise an attacker who can change the key in transit can read everything.
4. **Plan rotation.** Store the fingerprint of the key used with each ciphertext, keep old private keys until their data is re-encrypted or expired, and encrypt new data to the new key.

## Where to store private keys

| Environment | Recommended |
| --- | --- |
| Servers | A secret manager (AWS Secrets Manager, Google Secret Manager, Azure Key Vault, HashiCorp Vault, Doppler, 1Password) injected as an environment variable, or a file readable only by the service user |
| Kubernetes | A `Secret` mounted as a file, ideally synced from a secret manager; enable encryption at rest for etcd |
| Next.js / Vercel / Netlify | Server-side environment variables; never `NEXT_PUBLIC_*`; read only in `server-only` modules |
| Desktop (Tauri, Electron) | The OS keychain (macOS Keychain, Windows Credential Manager, libsecret), for example through the `keyring` crate |
| iOS | Keychain, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` |
| Android | Encrypt with a Keystore-backed AES key (Jetpack Security `EncryptedFile` or `EncryptedSharedPreferences`) |
| Browser | Avoid long-term private keys. If you must, generate them in the browser, keep them in IndexedDB, and accept that any script on the origin can read them |

HSMs and cloud KMS services do not yet widely support ML-KEM or ML-DSA keys. Until they do, a common pattern is envelope encryption: store the pqckit private key encrypted under a KMS key, and decrypt it into memory when the service starts.

## Generating keys

```sh
pqckit keygen --public server.pub --private server.key                      # ML-KEM-768
pqckit keygen --algorithm signing --public signer.pub --private signer.key  # ML-DSA-65
```

The CLI creates private key files with permissions `0600` on Unix. Or in code:

```js
const { publicKey, privateKey } = await PQC.generateKeyPair();
```

## Derived public keys

You only need to store the private key: `getPublicKey(privateKey)` recomputes the public key. This avoids the two getting out of sync.

## Backups

Private keys are short (99 characters for ML-KEM-768, 56 for ML-DSA-65), so they fit in a password manager or a printed recovery sheet. Losing an encryption private key means losing the data encrypted to it.
