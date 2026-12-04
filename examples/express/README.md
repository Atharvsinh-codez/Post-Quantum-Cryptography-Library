# Express example

A server that accepts messages encrypted with ML-KEM-768 and returns receipts signed with ML-DSA-65.

```sh
npm install
npm start          # terminal 1
npm run client     # terminal 2
```

`package.json` points at the local package (`file:../../packages/javascript`); build it first with `npm run build` in `packages/javascript`. In your own project use `npm install @pqckit/core`.

For production, generate keys once and pass them in through your secret manager:

```sh
node -e "import('@pqckit/core').then(async ({ PQC }) => { const e = await PQC.generateKeyPair(); const s = await PQC.generateSigningKeyPair(); console.log('PQC_ENCRYPTION_KEY=' + e.privateKey + '\nPQC_SIGNING_KEY=' + s.privateKey) })"
PQC_ENCRYPTION_KEY=pqsk_... PQC_SIGNING_KEY=pqsk_... npm start
```

Notes:

- The `context` (`"example/messages"`) binds ciphertexts to this endpoint. A ciphertext made for another purpose fails to decrypt here.
- Errors return only the stable error code (`DECRYPTION_FAILED`, `INVALID_CIPHERTEXT`, ...).
- This adds end-to-end encryption on top of HTTPS. It does not replace TLS. See `docs/tls.md`.
