"""Mandate signatures: a detached JWS (EdDSA / ed25519) over the mandate's JCS bytes.

Decided Dec 2, 2026 (actai ``context/04-decisions-and-voice.md``):

* The signed bytes are ``Mandate.canonical_bytes()``: the JCS (RFC 8785) form of the mandate
  without its signature. The JWS is detached: the payload is the mandate itself, not repeated.
* ``kid`` is the RFC 7638 JWK thumbprint of the public key: it names a key, not a person.
* ``signer`` is a URI naming who holds the key: ``did:key:…`` (level 1), the certificate identity
  at level 2 (e.g. ``mailto:…``), ``did:web:…`` for an organization (level 3), ``sim:principal``
  in experiments.
* ``level``: 0 unsigned, 1 an existing key, 2 an identity-based (keyless) certificate, 3 an
  organization key. Level 2 certificates go in the JWS ``x5c`` header; no level 2 source exists yet.
* ``delegated``: set when someone other than the signer produced the content and signed it with
  the signer's key under a standing mandate (e.g. a compiled task mandate). It records that the
  principal did not approve this text themselves.

``level``, ``signer`` and ``delegated`` sit inside the protected header, so they are signed; the
copies beside it are for readers and must match. ``verify`` fails closed.

Mandates signed before Dec 2, 2026 carry ``{"alg": "ed25519", "kid", "sig"}`` over sorted compact
JSON (``Mandate.legacy_canonical_bytes()``); ``verify`` still accepts them.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .jcs import jcs, jcs_bytes

if TYPE_CHECKING:
    from .mandate import Mandate

LEVELS = {0: "unsigned", 1: "existing key", 2: "identity certificate", 3: "organization key"}


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58(b: bytes) -> str:
    n = int.from_bytes(b, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = _B58[r] + out
    return "1" * (len(b) - len(b.lstrip(b"\0"))) + out


def _raw_public(public_key_pem: bytes) -> bytes:
    from cryptography.hazmat.primitives import serialization

    key = serialization.load_pem_public_key(public_key_pem)
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)  # type: ignore[union-attr]


def public_jwk(public_key_pem: bytes) -> dict[str, str]:
    """The OKP / Ed25519 JWK (RFC 8037) of a public key."""
    return {"kty": "OKP", "crv": "Ed25519", "x": b64url(_raw_public(public_key_pem))}


def jwk_thumbprint(jwk: dict[str, str]) -> str:
    """RFC 7638 thumbprint: SHA-256 over the required members in lexicographic order, base64url."""
    required = {k: jwk[k] for k in ("crv", "kty", "x")}
    return b64url(hashlib.sha256(jcs_bytes(required)).digest())


def did_key(public_key_pem: bytes) -> str:
    """``did:key`` for an Ed25519 key (multicodec 0xed01, base58btc)."""
    return "did:key:z" + _b58(b"\xed\x01" + _raw_public(public_key_pem))


def _public_from_jwk(jwk: dict[str, str]):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    return Ed25519PublicKey.from_public_bytes(b64url_decode(jwk["x"]))


@dataclass
class Signer:
    """A key and the identity that holds it. Key sources: ``ephemeral`` (experiments), ``from_pem_file``.

    Level 2 (keyless certificates) and level 3 (a key vault) are further sources with the same shape:
    they produce the signature bytes and, for level 2, an ``x5c`` chain.
    """

    private_key_pem: bytes = field(repr=False)
    signer: str
    level: int = 1
    x5c: list[str] | None = None

    @classmethod
    def ephemeral(cls, signer: str = "sim:principal", level: int = 1) -> "Signer":
        priv, _ = new_keypair()
        return cls(priv, signer, level)

    @classmethod
    def from_pem_file(cls, path: str | Path, signer: str | None = None, level: int = 1) -> "Signer":
        """A key the principal already has (level 1). ``signer`` defaults to the key's ``did:key``."""
        s = cls(Path(path).expanduser().read_bytes(), signer or "", level)
        if not s.signer:
            s.signer = did_key(s.public_key_pem)
        return s

    @property
    def public_key_pem(self) -> bytes:
        from cryptography.hazmat.primitives import serialization

        key = serialization.load_pem_private_key(self.private_key_pem, password=None)
        return key.public_key().public_bytes(  # type: ignore[union-attr]
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

    @property
    def jwk(self) -> dict[str, str]:
        return public_jwk(self.public_key_pem)

    @property
    def kid(self) -> str:
        return jwk_thumbprint(self.jwk)

    def key_entry(self) -> dict[str, Any]:
        """The public half, as saved in a run folder's ``keys.json``. Never the private key."""
        return {"kid": self.kid, "alg": "EdDSA", "jwk": self.jwk, "signer": self.signer, "level": self.level}

    def raw_sign(self, data: bytes) -> bytes:
        from cryptography.hazmat.primitives import serialization

        key = serialization.load_pem_private_key(self.private_key_pem, password=None)
        return key.sign(data)  # type: ignore[union-attr]


def sign(m: "Mandate", key: Signer | bytes, key_id: str | None = None, *, delegated: dict[str, Any] | None = None) -> "Mandate":
    """Sign ``m`` in place with a detached JWS. ``key`` is a ``Signer``, or a PEM private key with
    ``key_id`` used as the signer URI (level 1)."""
    s = key if isinstance(key, Signer) else Signer(key, key_id or "unknown", 1)
    header: dict[str, Any] = {"alg": "EdDSA", "kid": s.kid, "level": s.level, "signer": s.signer}
    if delegated:
        header["delegated"] = delegated
    if s.x5c:
        header["x5c"] = s.x5c
    protected = b64url(jcs_bytes(header))
    sig = s.raw_sign(f"{protected}.{b64url(m.canonical_bytes())}".encode())
    m.signature = {"format": "jws-detached", "level": s.level, "signer": s.signer, "kid": s.kid,
                   **({"delegated": delegated} if delegated else {}),
                   "protected": protected, "signature": b64url(sig)}
    return m


def signature_info(m: "Mandate") -> dict[str, Any]:
    """What the signature claims (not whether it verifies): level, signer, kid, delegated, format."""
    sig = m.signature or {}
    if not sig:
        return {"level": 0, "signer": None, "kid": None, "delegated": None, "format": None}
    if sig.get("format") == "jws-detached":
        try:
            h = json.loads(b64url_decode(sig["protected"]))
        except Exception:  # noqa: BLE001
            h = {}
        return {"level": h.get("level"), "signer": h.get("signer"), "kid": h.get("kid"),
                "delegated": h.get("delegated"), "format": "jws-detached"}
    return {"level": 1, "signer": None, "kid": sig.get("kid"), "delegated": None, "format": "legacy-ed25519"}


def _as_public(k: Any):
    """A public key from PEM bytes, a JWK dict, or a keys.json entry."""
    from cryptography.hazmat.primitives import serialization

    if isinstance(k, (bytes, bytearray)):
        return serialization.load_pem_public_key(bytes(k))
    if isinstance(k, str):
        return serialization.load_pem_public_key(k.encode())
    if isinstance(k, dict):
        return _public_from_jwk(k.get("jwk", k))
    raise TypeError("public key must be PEM bytes, a JWK or a keys.json entry")


def verify(m: "Mandate", keys: Any) -> bool:
    """True if ``m`` carries a valid signature by one of ``keys``.

    ``keys``: PEM bytes, a JWK, or a mapping ``kid -> PEM / JWK / keys.json entry`` (e.g. ``load_keys``).
    For a mapping, the key is chosen by the signature's ``kid``; a single key must match the ``kid``.
    """
    sig = m.signature
    if not sig:
        return False
    from cryptography.exceptions import InvalidSignature

    try:
        if sig.get("format") == "jws-detached":
            header = json.loads(b64url_decode(sig["protected"]))
            if header.get("alg") != "EdDSA":
                return False
            for k in ("level", "signer", "kid", "delegated"):  # reader copies must match the signed header
                if sig.get(k) != header.get(k):
                    return False
            kid = header.get("kid")
            if isinstance(keys, dict) and "kty" not in keys and "jwk" not in keys:
                if kid not in keys:
                    return False
                pub = _as_public(keys[kid])
            else:
                pub = _as_public(keys)
            raw = pub.public_bytes(*_raw_fmt())
            if jwk_thumbprint({"kty": "OKP", "crv": "Ed25519", "x": b64url(raw)}) != kid:
                return False
            pub.verify(b64url_decode(sig["signature"]), f"{sig['protected']}.{b64url(m.canonical_bytes())}".encode())
            return True
        # Legacy (before Dec 2, 2026): raw ed25519 over sorted compact JSON; kid was a name.
        if isinstance(keys, dict) and "kty" not in keys and "jwk" not in keys:
            cands = [keys[sig["kid"]]] if sig.get("kid") in keys else list(keys.values())
        else:
            cands = [keys]
        for k in cands:
            try:
                _as_public(k).verify(base64.b64decode(sig["sig"]), m.legacy_canonical_bytes())
                return True
            except InvalidSignature:
                continue
        return False
    except (InvalidSignature, KeyError, ValueError, TypeError):
        return False


def _raw_fmt():
    from cryptography.hazmat.primitives import serialization

    return serialization.Encoding.Raw, serialization.PublicFormat.Raw


def new_keypair() -> tuple[bytes, bytes]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    k = Ed25519PrivateKey.generate()
    priv = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    pub = k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return priv, pub


# ---------- keys.json (run folder) ----------

def save_public_key(path: str | Path, signer: Signer, *, note: str | None = None) -> None:
    """Add ``signer``'s public key to ``keys.json`` (created if missing; kept on resume). Never the private key."""
    p = Path(path)
    doc = json.loads(p.read_text()) if p.exists() else {
        "note": note or "Public keys that signed the mandates in this folder. Private keys are never saved.",
        "keys": {}}
    doc.setdefault("keys", {})
    if signer.kid not in doc["keys"]:
        e = signer.key_entry()
        doc["keys"][e.pop("kid")] = e
        p.write_text(json.dumps(doc, indent=1) + "\n")


def load_keys(path: str | Path) -> dict[str, dict[str, Any]]:
    """``kid -> entry`` from a ``keys.json``; usable as ``verify(m, keys)``."""
    return json.loads(Path(path).read_text()).get("keys", {})


__all__ = ["LEVELS", "Signer", "b64url", "did_key", "jcs", "jwk_thumbprint", "load_keys", "new_keypair",
           "public_jwk", "save_public_key", "sign", "signature_info", "verify"]
