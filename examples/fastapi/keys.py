"""Server key loading shared by the example. Keys are plain strings, so any secret store works."""

import os
import warnings

from pqckit import PQC


def _load(variable: str, generate) -> tuple[str, str]:
    private_key = os.environ.get(variable)
    if private_key is None:
        warnings.warn(f"{variable} is not set; using a temporary key that is lost on restart.")
        _, private_key = generate()
    return PQC.get_public_key(private_key), private_key


ENCRYPTION_PUBLIC, ENCRYPTION_PRIVATE = _load("PQC_ENCRYPTION_KEY", PQC.generate_key_pair)
SIGNING_PUBLIC, SIGNING_PRIVATE = _load("PQC_SIGNING_KEY", PQC.generate_signing_key_pair)
MESSAGE_CONTEXT = "example/messages"
