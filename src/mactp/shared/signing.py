"""ed25519 signing for mandates.

A mandate is signed over its canonical bytes (``Mandate.canonical_bytes()``, the
content without the signature). ``verify`` fails closed: no signature, a bad key or
a changed mandate all return ``False``.
"""

from __future__ import annotations

import base64
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .mandate import Mandate


def sign(m: Mandate, private_key_pem: bytes, key_id: str) -> Mandate:
    from cryptography.hazmat.primitives import serialization

    key = serialization.load_pem_private_key(private_key_pem, password=None)
    sig = key.sign(m.canonical_bytes())  # type: ignore[union-attr]
    m.signature = {"alg": "ed25519", "kid": key_id, "sig": base64.b64encode(sig).decode()}
    return m


def verify(m: Mandate, public_key_pem: bytes) -> bool:
    if not m.signature:
        return False
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization

    key = serialization.load_pem_public_key(public_key_pem)
    try:
        key.verify(base64.b64decode(m.signature["sig"]), m.canonical_bytes())  # type: ignore[union-attr]
        return True
    except InvalidSignature:
        return False


def new_keypair() -> tuple[bytes, bytes]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    k = Ed25519PrivateKey.generate()
    priv = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    pub = k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return priv, pub


__all__ = ["sign", "verify", "new_keypair"]
