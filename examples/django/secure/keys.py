"""Loads the server keys once from Django settings."""

import warnings
from functools import lru_cache

from django.conf import settings
from pqckit import PQC

MESSAGE_CONTEXT = "example/messages"


def _load(private_key, generate):
    if not private_key:
        warnings.warn("pqckit keys are not configured; using temporary keys.")
        _, private_key = generate()
    return {"public": PQC.get_public_key(private_key), "private": private_key}


@lru_cache(maxsize=None)
def server_keys():
    return {
        "encryption": _load(settings.PQC_ENCRYPTION_KEY, PQC.generate_key_pair),
        "signing": _load(settings.PQC_SIGNING_KEY, PQC.generate_signing_key_pair),
    }
