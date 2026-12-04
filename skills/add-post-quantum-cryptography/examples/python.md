# Python: FastAPI, Django, Flask

Based on `examples/fastapi`, `examples/django`, and `examples/flask` in the pqckit repository, all tested in CI. pqckit's Python API is synchronous.

## Shared key loading (`pqc_keys.py`)

```python
import os

from pqckit import PQC


def _load(variable: str, generate) -> tuple[str, str]:
    private_key = os.environ.get(variable)
    if private_key is None:
        if os.environ.get("ENV") == "production":
            raise RuntimeError(f"{variable} is not set")
        _, private_key = generate()  # temporary development key
    return PQC.get_public_key(private_key), private_key


ENCRYPTION_PUBLIC, ENCRYPTION_PRIVATE = _load("PQC_ENCRYPTION_KEY", PQC.generate_key_pair)
SIGNING_PUBLIC, SIGNING_PRIVATE = _load("PQC_SIGNING_KEY", PQC.generate_signing_key_pair)
MESSAGE_CONTEXT = "myapp/messages/v1"
```

## FastAPI

```python
import json
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from pqckit import PQC, PQCError

import pqc_keys as keys

app = FastAPI()


class EncryptedMessage(BaseModel):
    ciphertext: str


@app.get("/api/keys")
def public_keys() -> dict:
    return {
        "encryptionKey": keys.ENCRYPTION_PUBLIC,
        "signingKey": keys.SIGNING_PUBLIC,
        "fingerprint": PQC.inspect_key(keys.ENCRYPTION_PUBLIC)["fingerprint"],
    }


# Plain `def`: FastAPI runs it in a thread pool, so CPU-bound crypto does not block the event loop.
@app.post("/api/messages")
def receive(message: EncryptedMessage) -> dict:
    try:
        body = PQC.decrypt_json(message.ciphertext, keys.ENCRYPTION_PRIVATE, context=keys.MESSAGE_CONTEXT)
    except PQCError as error:
        raise HTTPException(status_code=400, detail=error.code) from None
    receipt = json.dumps({"received": True, "at": datetime.now(timezone.utc).isoformat()})
    return {"receipt": receipt, "signature": PQC.sign(receipt, keys.SIGNING_PRIVATE)}
```

## Django view

```python
import json

from django.http import JsonResponse
from django.views.decorators.http import require_POST
from pqckit import PQC, PQCError

from . import pqc_keys as keys


@require_POST
def receive(request):
    try:
        ciphertext = json.loads(request.body)["ciphertext"]
        body = PQC.decrypt_json(ciphertext, keys.ENCRYPTION_PRIVATE, context=keys.MESSAGE_CONTEXT)
    except PQCError as error:
        return JsonResponse({"error": error.code}, status=400)
    except (ValueError, KeyError, TypeError):
        return JsonResponse({"error": "INVALID_INPUT"}, status=400)
    return JsonResponse({"ok": True})
```

API clients that post JSON without a browser session usually need `@csrf_exempt` plus their own authentication; keep CSRF protection for browser forms.

## Flask

```python
from flask import Flask, jsonify, request
from pqckit import PQC, PQCError

import pqc_keys as keys

app = Flask(__name__)


@app.errorhandler(PQCError)
def pqc_error(error: PQCError):
    return jsonify(error=error.code), 400


@app.post("/api/messages")
def receive():
    body = PQC.decrypt_json(request.get_json()["ciphertext"], keys.ENCRYPTION_PRIVATE, context=keys.MESSAGE_CONTEXT)
    return jsonify(ok=True)
```

## Encrypting model fields

```python
# Django model save / SQLAlchemy event: store text ciphertexts in a TextField
record.ssn = PQC.encrypt(ssn, keys.ENCRYPTION_PUBLIC, context=f"users/{record.pk}/ssn")
ssn = PQC.decrypt(record.ssn, keys.ENCRYPTION_PRIVATE, context=f"users/{record.pk}/ssn")
```

Use `TextField` / `Text`, not `CharField(max_length=255)`: ciphertexts are at least about 1.5 K characters.

## Signed webhooks

```python
payload = json.dumps(event, separators=(",", ":"))
headers = {"X-Signature": PQC.sign(payload, keys.SIGNING_PRIVATE, context="webhooks/v1")}
# Receiver
if not PQC.verify(raw_body, request.headers["X-Signature"], SENDER_PUBLIC_KEY, context="webhooks/v1"):
    abort(401)
```

A 4412-character signature fits in most servers' header limits (about 8 KB total); put it in the body if you also send other large headers.

## Tests (pytest)

```python
import pytest
from pqckit import PQC, PQCError


def test_round_trip_and_tamper():
    public_key, private_key = PQC.generate_key_pair()
    ct = PQC.encrypt("hello", public_key, context="t")
    assert PQC.decrypt(ct, private_key, context="t") == "hello"
    with pytest.raises(PQCError) as error:
        PQC.decrypt(ct, private_key, context="other")
    assert error.value.code == "DECRYPTION_FAILED"
```
