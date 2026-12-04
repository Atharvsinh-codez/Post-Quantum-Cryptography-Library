"""Cross-language interoperability check, Python side.

Usage:
  python interop.py produce <dir>   write keys, ciphertexts and signatures made by Python
  python interop.py consume <dir> <producer>   check artifacts made by another language
"""
import json
import pathlib
import sys

from pqckit import PQC

MESSAGE = "interop: Grüße 🔐"


def produce(directory: pathlib.Path) -> None:
    enc_pub, enc_priv = PQC.generate_key_pair()
    hyb_pub, hyb_priv = PQC.generate_key_pair("X-Wing")
    sig_pub, sig_priv = PQC.generate_signing_key_pair()
    slh_pub, slh_priv = PQC.generate_signing_key_pair("SLH-DSA-SHA2-128f")
    shared_secret, kem_ciphertext = PQC.encapsulate(enc_pub)
    artifacts = {
        "encryption": {"publicKey": enc_pub, "privateKey": enc_priv,
                       "ciphertext": PQC.encrypt(MESSAGE, enc_pub, context="ctx")},
        "hybrid": {"publicKey": hyb_pub, "privateKey": hyb_priv,
                   "ciphertext": PQC.encrypt(MESSAGE, hyb_pub)},
        "json": {"ciphertext": PQC.encrypt_json({"a": [1, 2, 3], "b": MESSAGE}, enc_pub)},
        "signing": {"publicKey": sig_pub, "privateKey": sig_priv,
                    "signature": PQC.sign(MESSAGE, sig_priv, context="ctx")},
        "slh": {"publicKey": slh_pub, "privateKey": slh_priv, "signature": PQC.sign(MESSAGE, slh_priv)},
        "kem": {"sharedSecret": shared_secret.hex(), "ciphertext": kem_ciphertext.hex()},
    }
    (directory / "python.json").write_text(json.dumps(artifacts))
    PQC.encrypt_file(directory / "message.txt", directory / "python.pqc", enc_pub)


def consume(directory: pathlib.Path, producer: str) -> None:
    a = json.loads((directory / f"{producer}.json").read_text())
    assert PQC.decrypt(a["encryption"]["ciphertext"], a["encryption"]["privateKey"], context="ctx") == MESSAGE
    assert PQC.decrypt(a["hybrid"]["ciphertext"], a["hybrid"]["privateKey"]) == MESSAGE
    assert PQC.decrypt_json(a["json"]["ciphertext"], a["encryption"]["privateKey"]) == {"a": [1, 2, 3], "b": MESSAGE}
    assert PQC.verify(MESSAGE, a["signing"]["signature"], a["signing"]["publicKey"], context="ctx")
    assert not PQC.verify(MESSAGE, a["signing"]["signature"], a["signing"]["publicKey"])
    assert PQC.verify(MESSAGE, a["slh"]["signature"], a["slh"]["publicKey"])
    secret = PQC.decapsulate(bytes.fromhex(a["kem"]["ciphertext"]), a["encryption"]["privateKey"])
    assert secret.hex() == a["kem"]["sharedSecret"]
    PQC.decrypt_file(directory / f"{producer}.pqc", directory / f"{producer}.py.out", a["encryption"]["privateKey"])
    assert (directory / f"{producer}.py.out").read_text() == MESSAGE
    print(f"python: verified artifacts from {producer}")


if __name__ == "__main__":
    command, directory = sys.argv[1], pathlib.Path(sys.argv[2])
    produce(directory) if command == "produce" else consume(directory, sys.argv[3])
