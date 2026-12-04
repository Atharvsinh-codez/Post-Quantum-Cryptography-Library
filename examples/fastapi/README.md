# FastAPI example

A service that accepts messages encrypted with ML-KEM-768 (`/api/messages`) and returns receipts signed with ML-DSA-65. Clients fetch the public keys from `/api/keys`.

```sh
pip install -r requirements.txt
uvicorn app:app --reload
pytest              # end-to-end test with the framework's test client
```

Set real keys in production (generate them once with `python -c "from pqckit import PQC; print(PQC.generate_key_pair()[1]); print(PQC.generate_signing_key_pair()[1])"`):

```sh
export PQC_ENCRYPTION_KEY=pqsk_...
export PQC_SIGNING_KEY=pqsk_...
```

Any client works. With the JavaScript package in a browser:

```js
const keys = await (await fetch("/api/keys")).json();
const ciphertext = await PQC.encryptJSON({ text: "hi" }, keys.encryptionKey, { context: "example/messages" });
await fetch("/api/messages", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ ciphertext }) });
```

This adds end-to-end encryption on top of HTTPS; keep TLS enabled. Errors return only the stable error code.
