"""Flask app that receives post-quantum encrypted messages and signs its receipts.

    flask --app app run
"""

import json
from datetime import datetime, timezone

from flask import Flask, jsonify, request
from pqckit import PQC, PQCError

import keys

app = Flask(__name__)


@app.get("/api/keys")
def public_keys():
    return {"encryptionKey": keys.ENCRYPTION_PUBLIC, "signingKey": keys.SIGNING_PUBLIC}


@app.post("/api/messages")
def receive():
    payload = request.get_json(silent=True) or {}
    body = PQC.decrypt_json(payload.get("ciphertext", ""), keys.ENCRYPTION_PRIVATE, context=keys.MESSAGE_CONTEXT)
    receipt = json.dumps({"received": body, "at": datetime.now(timezone.utc).isoformat()})
    return {"receipt": receipt, "signature": PQC.sign(receipt, keys.SIGNING_PRIVATE)}


@app.errorhandler(PQCError)
def crypto_error(error: PQCError):
    # Only the stable code goes back to the client.
    return jsonify(error=error.code), 400
