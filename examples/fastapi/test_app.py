from fastapi.testclient import TestClient
from pqckit import PQC

from app import app

client = TestClient(app)


def test_encrypted_round_trip():
    server = client.get("/api/keys").json()
    ciphertext = PQC.encrypt_json({"text": "Hello, World!"}, server["encryptionKey"], context="example/messages")
    response = client.post("/api/messages", json={"ciphertext": ciphertext})
    assert response.status_code == 200
    body = response.json()
    assert PQC.verify(body["receipt"], body["signature"], server["signingKey"])
    assert '"Hello, World!"' in body["receipt"]


def test_rejects_wrong_context_and_garbage():
    server = client.get("/api/keys").json()
    ciphertext = PQC.encrypt("x", server["encryptionKey"], context="other")
    assert client.post("/api/messages", json={"ciphertext": ciphertext}).json() == {"detail": "DECRYPTION_FAILED"}
    assert client.post("/api/messages", json={"ciphertext": "pqct_AAAA"}).status_code == 400
