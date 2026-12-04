import json
import os

import pytest

from pqckit import PQC, PQCError


def raises(code):
    class _Ctx:
        def __enter__(self):
            self.cm = pytest.raises(PQCError)
            self.info = self.cm.__enter__()
            return self.info

        def __exit__(self, *exc):
            result = self.cm.__exit__(*exc)
            assert self.info.value.code == code, self.info.value
            return result

    return _Ctx()


def test_quick_start_encryption():
    public_key, private_key = PQC.generate_key_pair()
    assert public_key.startswith("pqpk_") and private_key.startswith("pqsk_")
    encrypted = PQC.encrypt("Hello, World!", public_key)
    assert encrypted.startswith("pqct_")
    assert PQC.decrypt(encrypted, private_key) == "Hello, World!"
    assert PQC.encrypt("Hello, World!", public_key) != encrypted
    assert PQC.decrypt(PQC.encrypt("π ≈ 3.14 🔐", public_key), private_key) == "π ≈ 3.14 🔐"


def test_quick_start_signatures():
    public_key, private_key = PQC.generate_signing_key_pair()
    signature = PQC.sign("message", private_key)
    assert PQC.verify("message", signature, public_key) is True
    assert PQC.verify("message!", signature, public_key) is False
    assert PQC.verify("message", "not base64 !!", public_key) is False
    raw = PQC.sign_bytes(b"message", private_key)
    assert len(raw) == 3309
    assert PQC.verify(b"message", raw, public_key)
    scoped = PQC.sign("m", private_key, context="login")
    assert PQC.verify("m", scoped, public_key, context="login")
    assert not PQC.verify("m", scoped, public_key)
    with raises("INVALID_INPUT"):
        PQC.sign("m", private_key, context="x" * 256)


def test_json_bytes_and_context():
    public_key, private_key = PQC.generate_key_pair()
    value = {"user": "ada", "roles": ["admin"], "n": 1.5, "none": None}
    assert PQC.decrypt_json(PQC.encrypt_json(value, public_key), private_key) == value
    with raises("INVALID_INPUT"):
        PQC.encrypt_json(object(), public_key)
    with raises("INVALID_INPUT"):
        PQC.decrypt_json(PQC.encrypt("not json", public_key), private_key)

    blob = bytes(range(256))
    ciphertext = PQC.encrypt_bytes(blob, public_key)
    assert isinstance(ciphertext, bytes)
    assert PQC.decrypt_bytes(ciphertext, private_key) == blob
    assert PQC.decrypt_bytes(bytearray(ciphertext), private_key) == blob
    assert PQC.decrypt_bytes(memoryview(ciphertext), private_key) == blob
    with raises("INVALID_INPUT"):
        PQC.decrypt(ciphertext, private_key)

    scoped = PQC.encrypt("42", public_key, context="user:7")
    assert PQC.decrypt(scoped, private_key, context=b"user:7") == "42"
    with raises("DECRYPTION_FAILED"):
        PQC.decrypt(scoped, private_key, context="user:8")


@pytest.mark.parametrize("algorithm", ["ML-KEM-768", "ML-KEM-1024", "X-Wing"])
def test_encryption_algorithms(algorithm):
    public_key, private_key = PQC.generate_key_pair(algorithm)
    assert PQC.inspect_key(public_key)["algorithm"] == algorithm
    assert PQC.decrypt(PQC.encrypt(algorithm, public_key), private_key) == algorithm


@pytest.mark.parametrize("algorithm", ["ML-DSA-44", "ML-DSA-87", "SLH-DSA-SHA2-128f", "SLH-DSA-SHAKE-128f"])
def test_signature_algorithms(algorithm):
    public_key, private_key = PQC.generate_signing_key_pair(algorithm)
    signature = PQC.sign(algorithm, private_key)
    assert PQC.verify(algorithm, signature, public_key)
    assert not PQC.verify("x", signature, public_key)


def test_tampering_and_misuse():
    public_key, private_key = PQC.generate_key_pair()
    _, other_private = PQC.generate_key_pair()
    signing_public, signing_private = PQC.generate_signing_key_pair()
    ciphertext = PQC.encrypt_bytes("secret", public_key)
    with raises("DECRYPTION_FAILED"):
        PQC.decrypt_bytes(ciphertext, other_private)
    for index in (5, 600, len(ciphertext) - 1):
        modified = bytearray(ciphertext)
        modified[index] ^= 1
        with raises("DECRYPTION_FAILED"):
            PQC.decrypt_bytes(modified, private_key)
    with raises("INVALID_CIPHERTEXT"):
        PQC.decrypt_bytes(ciphertext[:200], private_key)
    with raises("INVALID_CIPHERTEXT"):
        PQC.decrypt("hello", private_key)
    with raises("WRONG_KEY_TYPE"):
        PQC.encrypt("x", signing_public)
    with raises("WRONG_KEY_TYPE"):
        PQC.encrypt("x", private_key)
    with raises("WRONG_KEY_TYPE"):
        PQC.sign("x", private_key)
    with raises("WRONG_KEY_TYPE"):
        PQC.verify("x", "AAAA", public_key)
    with raises("INVALID_KEY"):
        PQC.encrypt("x", (public_key, private_key))
    with raises("INVALID_INPUT"):
        PQC.encrypt(42, public_key)
    with raises("UNSUPPORTED_ALGORITHM"):
        PQC.generate_key_pair("RSA-2048")
    with raises("INVALID_INPUT"):
        PQC.generate_signing_key_pair("ML-KEM-768")
    error = pytest.raises(PQCError, PQC.decrypt, "pqct_AAAA", private_key[:-5]).value
    assert private_key[5:30] not in str(error) and private_key[5:30] not in repr(error)


def test_shared_secret_hkdf_and_symmetric():
    public_key, private_key = PQC.generate_key_pair()
    shared_secret, ciphertext = PQC.encapsulate(public_key)
    assert len(shared_secret) == 32 and len(ciphertext) == 1088
    assert PQC.decapsulate(ciphertext, private_key) == shared_secret
    key = PQC.derive_key(shared_secret, info="test session")
    assert len(key) == 32 and key != PQC.derive_key(shared_secret, info="other")
    sealed = PQC.symmetric_encrypt("ping", key, aad="seq=1")
    assert PQC.symmetric_decrypt(sealed, key, aad="seq=1") == b"ping"
    with raises("DECRYPTION_FAILED"):
        PQC.symmetric_decrypt(sealed, key, aad="seq=2")
    okm = PQC.derive_key(
        b"\x0b" * 22,
        info=bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"),
        salt=bytes.fromhex("000102030405060708090a0b0c"),
        length=42,
    )
    assert okm.hex() == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    assert len(PQC.random_bytes(16)) == 16


def test_keys_import_export_inspect():
    public_key, private_key = PQC.generate_key_pair()
    assert PQC.get_public_key(private_key) == public_key
    info = PQC.inspect_key(private_key)
    assert (info["type"], info["algorithm"], info["usage"]) == ("private", "ML-KEM-768", "encryption")
    assert info["fingerprint"] == PQC.inspect_key(public_key)["fingerprint"]
    assert PQC.export_key(public_key) == public_key
    assert PQC.import_key(f"  {public_key}\n") == public_key
    assert PQC.import_key(PQC.export_key(private_key, "bytes")) == private_key
    raw = PQC.export_key(public_key, "raw")
    assert len(raw) == 1184
    assert PQC.import_key(raw, format="raw", type="public", algorithm="ML-KEM-768") == public_key
    with raises("INVALID_KEY"):
        PQC.import_key(raw, format="raw", type="public", algorithm="ML-KEM-1024")


def test_algorithms():
    algorithms = PQC.algorithms()
    assert len(algorithms) == 18
    assert [a["name"] for a in algorithms if a["is_default"]] == ["ML-KEM-768", "ML-DSA-65"]


def test_files(tmp_path):
    public_key, private_key = PQC.generate_key_pair()
    data = os.urandom(300_000)
    (tmp_path / "plain.bin").write_bytes(data)
    assert PQC.encrypt_file(tmp_path / "plain.bin", tmp_path / "sealed.pqc", public_key) == len(data)
    assert PQC.decrypt_file(tmp_path / "sealed.pqc", str(tmp_path / "opened.bin"), private_key) == len(data)
    assert (tmp_path / "opened.bin").read_bytes() == data
    sealed = (tmp_path / "sealed.pqc").read_bytes()
    assert PQC.decrypt_bytes(sealed, private_key) == data
    (tmp_path / "sealed.pqc").write_bytes(sealed[:-30])
    with raises("DECRYPTION_FAILED"):
        PQC.decrypt_file(tmp_path / "sealed.pqc", tmp_path / "rejected.bin", private_key)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["opened.bin", "plain.bin", "sealed.pqc"]
    with raises("IO_ERROR"):
        PQC.encrypt_file(tmp_path / "missing", tmp_path / "out", public_key)
