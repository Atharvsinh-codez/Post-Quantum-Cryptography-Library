from pqckit import PQC

from app import app


def test_encrypted_round_trip():
    client = app.test_client()
    server = client.get("/api/keys").get_json()
    ciphertext = PQC.encrypt_json({"text": "Hello, World!"}, server["encryptionKey"], context="example/messages")
    body = client.post("/api/messages", json={"ciphertext": ciphertext}).get_json()
    assert PQC.verify(body["receipt"], body["signature"], server["signingKey"])


def test_errors_return_codes():
    client = app.test_client()
    response = client.post("/api/messages", json={"ciphertext": "not a ciphertext"})
    assert response.status_code == 400
    assert response.get_json()["error"] == "INVALID_CIPHERTEXT"
