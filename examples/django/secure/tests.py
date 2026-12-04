from django.test import SimpleTestCase
from pqckit import PQC


class SecureMessagesTest(SimpleTestCase):
    def test_encrypted_round_trip(self):
        server = self.client.get("/api/keys").json()
        ciphertext = PQC.encrypt_json({"text": "Hello"}, server["encryptionKey"], context="example/messages")
        body = self.client.post("/api/messages", {"ciphertext": ciphertext}, content_type="application/json").json()
        self.assertTrue(PQC.verify(body["receipt"], body["signature"], server["signingKey"]))

    def test_rejects_wrong_context(self):
        server = self.client.get("/api/keys").json()
        text = PQC.encrypt("x", server["encryptionKey"], context="other")
        response = self.client.post("/api/messages", {"ciphertext": text}, content_type="application/json")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["error"], "DECRYPTION_FAILED")
