"""FastAPI service that receives post-quantum encrypted messages and signs its receipts.

    uvicorn app:app --reload
"""

import json
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from pqckit import PQC, PQCError

import keys

app = FastAPI(title="pqckit example")


class EncryptedMessage(BaseModel):
    ciphertext: str


class SignedReceipt(BaseModel):
    receipt: str
    signature: str


@app.get("/api/keys")
def public_keys() -> dict:
    return {
        "encryptionKey": keys.ENCRYPTION_PUBLIC,
        "signingKey": keys.SIGNING_PUBLIC,
        "fingerprint": PQC.inspect_key(keys.ENCRYPTION_PUBLIC)["fingerprint"],
    }


# A plain `def` endpoint runs in FastAPI's thread pool, so the CPU-bound crypto does not block
# the event loop.
@app.post("/api/messages")
def receive(message: EncryptedMessage) -> SignedReceipt:
    try:
        body = PQC.decrypt_json(message.ciphertext, keys.ENCRYPTION_PRIVATE, context=keys.MESSAGE_CONTEXT)
    except PQCError as error:
        raise HTTPException(status_code=400, detail=error.code) from None
    receipt = json.dumps({"received": body, "at": datetime.now(timezone.utc).isoformat()})
    return SignedReceipt(receipt=receipt, signature=PQC.sign(receipt, keys.SIGNING_PRIVATE))
