"""pqckit: post-quantum cryptography with a small, secure-by-default API.

>>> from pqckit import PQC
>>> public_key, private_key = PQC.generate_key_pair()
>>> encrypted = PQC.encrypt("Hello, World!", public_key)
>>> PQC.decrypt(encrypted, private_key)
'Hello, World!'

Encryption uses ML-KEM-768 (FIPS 203) with HPKE (RFC 9180) and AES-256-GCM. Signatures use
ML-DSA-65 (FIPS 204) unless you choose another algorithm. Keys are plain strings
(``pqpk_...`` public, ``pqsk_...`` private) that can be stored anywhere text can.
"""

from __future__ import annotations

import json as _json
import os as _os
from typing import Any, Dict, List, Optional, Tuple, Union

from . import _native
from ._native import PQCError as _NativeError

__all__ = ["PQC", "PQCError", "__version__"]
__version__: str = _native.VERSION

Data = Union[str, bytes, bytearray, memoryview]
PathLike = Union[str, "_os.PathLike[str]"]


class PQCError(Exception):
    """Every error raised by pqckit. ``code`` is stable across all language bindings.

    Messages never contain keys, shared secrets or plaintext.
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code

    def __repr__(self) -> str:
        return f"PQCError({self.code!r}, {str(self)!r})"


def _call(function, *args):
    try:
        return function(*args)
    except _NativeError as error:
        code, message = error.args
        raise PQCError(code, message) from None


def _bytes(data: Data, name: str = "data") -> bytes:
    if isinstance(data, str):
        return data.encode("utf-8")
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data)
    raise PQCError("INVALID_INPUT", f"{name} must be str, bytes, bytearray or memoryview")


def _optional(data: Optional[Data], name: str) -> bytes:
    return b"" if data is None else _bytes(data, name)


def _key(key: Any, name: str) -> str:
    if not isinstance(key, str):
        raise PQCError(
            "INVALID_KEY",
            f"{name} must be a key string (pqpk_... or pqsk_...); "
            "generate_key_pair() returns (public_key, private_key)",
        )
    return key


class PQC:
    """The pqckit API. All methods are static; there is nothing to configure."""

    version = __version__

    # ---- Keys -------------------------------------------------------------------------------

    @staticmethod
    def generate_key_pair(algorithm: Optional[str] = None) -> Tuple[str, str]:
        """Generate an encryption key pair. Returns ``(public_key, private_key)``.

        ``algorithm`` defaults to ``"ML-KEM-768"``. ``"ML-KEM-1024"`` and the hybrid ``"X-Wing"``
        (X25519 + ML-KEM-768) are also available.
        """
        return _call(_native.generate_key_pair, algorithm or "")

    @staticmethod
    def generate_signing_key_pair(algorithm: Optional[str] = None) -> Tuple[str, str]:
        """Generate a signing key pair. Returns ``(public_key, private_key)``.

        ``algorithm`` defaults to ``"ML-DSA-65"``. ML-DSA-44/87 and the SLH-DSA parameter sets
        (for example ``"SLH-DSA-SHA2-128s"``) are also available.
        """
        return _call(_native.generate_signing_key_pair, algorithm or "")

    @staticmethod
    def get_public_key(private_key: str) -> str:
        """Recompute the public key that belongs to a private key."""
        return _call(_native.public_key_from_private, _key(private_key, "private_key"))

    @staticmethod
    def inspect_key(key: str) -> Dict[str, str]:
        """Describe a key without revealing it: type, algorithm, usage and fingerprint."""
        return _call(_native.key_info, _key(key, "key"))

    @staticmethod
    def export_key(key: str, format: str = "text") -> Union[str, bytes]:
        """Export a key as ``"text"`` (str), ``"bytes"`` (versioned binary) or ``"raw"``
        (the encoding defined by the algorithm's standard)."""
        key = _key(key, "key")
        if format == "text":
            return _call(_native.import_key, key.encode(), "text", "", "")
        return _call(_native.export_key, key, format)

    @staticmethod
    def import_key(
        data: Data,
        format: Optional[str] = None,
        type: Optional[str] = None,
        algorithm: Optional[str] = None,
    ) -> str:
        """Import and validate a key. Returns its text form.

        ``format`` defaults to ``"text"`` for str and ``"bytes"`` for binary data. The ``"raw"``
        format also needs ``type`` (``"public"`` or ``"private"``) and ``algorithm``.
        """
        if format is None:
            format = "text" if isinstance(data, str) else "bytes"
        return _call(_native.import_key, _bytes(data, "key"), format, type or "", algorithm or "")

    # ---- Encryption -------------------------------------------------------------------------

    @staticmethod
    def encrypt(data: Data, public_key: str, context: Optional[Data] = None) -> str:
        """Encrypt text or bytes. Returns a text ciphertext (``pqct_...``)."""
        return _call(
            _native.encrypt_to_text,
            _bytes(data),
            _key(public_key, "public_key"),
            _optional(context, "context"),
        )

    @staticmethod
    def decrypt(ciphertext: Data, private_key: str, context: Optional[Data] = None) -> str:
        """Decrypt to text. Accepts a text or binary ciphertext."""
        plaintext = PQC.decrypt_bytes(ciphertext, private_key, context)
        try:
            return plaintext.decode("utf-8")
        except UnicodeDecodeError:
            raise PQCError("INVALID_INPUT", "plaintext is not UTF-8 text; use decrypt_bytes") from None

    @staticmethod
    def encrypt_bytes(data: Data, public_key: str, context: Optional[Data] = None) -> bytes:
        """Encrypt text or bytes. Returns the compact binary ciphertext."""
        return _call(
            _native.encrypt, _bytes(data), _key(public_key, "public_key"), _optional(context, "context")
        )

    @staticmethod
    def decrypt_bytes(ciphertext: Data, private_key: str, context: Optional[Data] = None) -> bytes:
        """Decrypt to bytes. Accepts a text or binary ciphertext."""
        return _call(
            _native.decrypt,
            _bytes(ciphertext, "ciphertext"),
            _key(private_key, "private_key"),
            _optional(context, "context"),
        )

    @staticmethod
    def encrypt_json(value: Any, public_key: str, context: Optional[Data] = None) -> str:
        """Serialize ``value`` as JSON and encrypt it. Returns a text ciphertext."""
        try:
            text = _json.dumps(value, separators=(",", ":"), ensure_ascii=False)
        except (TypeError, ValueError):
            raise PQCError("INVALID_INPUT", "value cannot be serialized as JSON") from None
        return PQC.encrypt(text, public_key, context)

    @staticmethod
    def decrypt_json(ciphertext: Data, private_key: str, context: Optional[Data] = None) -> Any:
        """Decrypt and parse a JSON value."""
        text = PQC.decrypt(ciphertext, private_key, context)
        try:
            return _json.loads(text)
        except ValueError:
            raise PQCError("INVALID_INPUT", "plaintext is not JSON") from None

    @staticmethod
    def encrypt_file(
        source: PathLike, destination: PathLike, public_key: str, context: Optional[Data] = None
    ) -> int:
        """Encrypt a file with bounded memory. Returns the number of plaintext bytes."""
        return _call(
            _native.encrypt_file,
            _os.fspath(source),
            _os.fspath(destination),
            _key(public_key, "public_key"),
            _optional(context, "context"),
        )

    @staticmethod
    def decrypt_file(
        source: PathLike, destination: PathLike, private_key: str, context: Optional[Data] = None
    ) -> int:
        """Decrypt a file. ``destination`` is only created if the whole file authenticates."""
        return _call(
            _native.decrypt_file,
            _os.fspath(source),
            _os.fspath(destination),
            _key(private_key, "private_key"),
            _optional(context, "context"),
        )

    # ---- Signatures -------------------------------------------------------------------------

    @staticmethod
    def sign(message: Data, private_key: str, context: Optional[Data] = None) -> str:
        """Sign text or bytes. Returns the signature as base64url text."""
        return _native.base64url_encode(PQC.sign_bytes(message, private_key, context))

    @staticmethod
    def sign_bytes(message: Data, private_key: str, context: Optional[Data] = None) -> bytes:
        """Sign text or bytes. Returns the raw FIPS 204 / FIPS 205 signature."""
        return _call(
            _native.sign,
            _bytes(message, "message"),
            _key(private_key, "private_key"),
            _optional(context, "context"),
        )

    @staticmethod
    def verify(message: Data, signature: Data, public_key: str, context: Optional[Data] = None) -> bool:
        """Verify a signature given as base64url text or raw bytes.

        Returns ``False`` when the signature does not match; raises only when the key is unusable.
        """
        if isinstance(signature, str):
            try:
                raw = _native.base64url_decode(signature)
            except _NativeError:
                raw = b""
        else:
            raw = _bytes(signature, "signature")
        return _call(
            _native.verify,
            _bytes(message, "message"),
            raw,
            _key(public_key, "public_key"),
            _optional(context, "context"),
        )

    # ---- Key establishment and symmetric helpers --------------------------------------------

    @staticmethod
    def encapsulate(public_key: str) -> Tuple[bytes, bytes]:
        """Establish a shared secret (replaces ECDH / X25519).

        Returns ``(shared_secret, ciphertext)``. Send ``ciphertext`` to the key owner, who calls
        :meth:`decapsulate`. Never transmit ``shared_secret``.
        """
        return _call(_native.encapsulate, _key(public_key, "public_key"))

    @staticmethod
    def decapsulate(ciphertext: Data, private_key: str) -> bytes:
        """Recover the shared secret from a KEM ciphertext."""
        return _call(_native.decapsulate, _bytes(ciphertext, "ciphertext"), _key(private_key, "private_key"))

    @staticmethod
    def derive_key(secret: Data, info: Data, salt: Optional[Data] = None, length: int = 32) -> bytes:
        """Derive key material with HKDF-SHA256. ``info`` names the purpose of the key."""
        return _call(
            _native.derive_key, _bytes(secret, "secret"), _optional(salt, "salt"), _bytes(info, "info"), length
        )

    @staticmethod
    def symmetric_encrypt(data: Data, key: Data, aad: Optional[Data] = None) -> bytes:
        """AES-256-GCM with a 32-byte key and a random nonce."""
        return _call(_native.symmetric_encrypt, _bytes(data), _bytes(key, "key"), _optional(aad, "aad"))

    @staticmethod
    def symmetric_decrypt(ciphertext: Data, key: Data, aad: Optional[Data] = None) -> bytes:
        """Decrypt the output of :meth:`symmetric_encrypt`."""
        return _call(
            _native.symmetric_decrypt, _bytes(ciphertext, "ciphertext"), _bytes(key, "key"), _optional(aad, "aad")
        )

    @staticmethod
    def random_bytes(length: int) -> bytes:
        """Cryptographically secure random bytes."""
        return _call(_native.random_bytes, length)

    @staticmethod
    def algorithms() -> List[Dict[str, Any]]:
        """List the supported algorithms with their sizes and standards."""
        return _native.algorithms()
