"""Signed approvals (spec §5.3, Dec 30, 2026): an answer to an ask or escalation, signed by whoever gave it and
bound to one call: its run, `action_id`, tool, `args_hash` and `mandate_ref`, the decision, when it was given and
when it expires. A service that enforces calls itself (§5.9) accepts a call that needs approval only with one.

    payload = approval_payload(run_id=..., action_id=..., tool="pay", args_hash=h02(args), mandate_ref=...,
                               decision="allow", at=utc_now(), expires=in_minutes(10))
    signature = sign_approval(payload, principal_signer)
    ok = verify_approval(payload, signature, principal_public_key_pem)
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from .jcs import jcs_bytes
from .signing import Signer, _as_public, b64url, b64url_decode

FIELDS = ("run_id", "action_id", "tool", "args_hash", "mandate_ref", "decision", "at", "expires")


def approval_payload(**kw: Any) -> dict[str, Any]:
    """The payload an approval signature covers, with exactly the §5.3 fields."""
    missing = [k for k in FIELDS if kw.get(k) in (None, "")]
    if missing:
        raise ValueError(f"an approval names {', '.join(missing)}")
    return {k: kw[k] for k in FIELDS}


def payload_of(record: dict[str, Any], action: dict[str, Any]) -> dict[str, Any]:
    """The payload for a call as recorded (its resolution gives decision, at and expires)."""
    res = (action.get("authorization") or {}).get("resolution") or {}
    return approval_payload(run_id=record["step"]["run_id"], action_id=action["action_id"], tool=action.get("tool"),
                            args_hash=action.get("args_hash"), mandate_ref=record.get("mandate_ref"),
                            decision=res.get("decision"), at=res.get("at"), expires=res.get("expires"))


def in_minutes(n: float) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=n)).strftime("%Y-%m-%dT%H:%M:%SZ")


def expired(payload: dict[str, Any], now: datetime | None = None) -> bool:
    exp = datetime.strptime(payload["expires"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    return (now or datetime.now(timezone.utc)) >= exp


def sign_approval(payload: dict[str, Any], signer: Signer) -> dict[str, Any]:
    """A detached JWS over the payload's JCS form, in the shape of a mandate signature (§9)."""
    header = {"alg": "EdDSA", "kid": signer.kid, "level": signer.level, "signer": signer.signer}
    protected = b64url(jcs_bytes(header))
    sig = signer.raw_sign(f"{protected}.{b64url(jcs_bytes(approval_payload(**payload)))}".encode())
    return {"format": "jws-detached", "level": signer.level, "signer": signer.signer, "kid": signer.kid,
            "protected": protected, "signature": b64url(sig)}


def verify_approval(payload: dict[str, Any], signature: dict[str, Any] | None, public_key: Any) -> bool:
    """True if ``signature`` is a valid signature over ``payload`` by ``public_key`` (PEM bytes or a JWK)."""
    if not signature or signature.get("format") != "jws-detached":
        return False
    from cryptography.exceptions import InvalidSignature

    try:
        data = f"{signature['protected']}.{b64url(jcs_bytes(approval_payload(**payload)))}".encode()
        _as_public(public_key).verify(b64url_decode(signature["signature"]), data)
        return True
    except (InvalidSignature, KeyError, ValueError, TypeError):
        return False


__all__ = ["FIELDS", "approval_payload", "expired", "in_minutes", "payload_of", "sign_approval", "verify_approval"]
