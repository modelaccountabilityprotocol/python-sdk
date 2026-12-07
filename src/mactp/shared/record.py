"""MAP-Action records: one per proposed action, executed or blocked.

A record is made in two steps (Dec 6, 2026):

    evidence(...)            -> ActionEvidence   what happened; no format decisions (``evidence.py``)
    serialize(ev, version)   -> dict             the record in one ``map_version``

``build_record(...)`` does both, with the default version. Serializers are registered by version in
``SERIALIZERS``; one log holds records of one version.

Each record carries the Accountability Chain:

    explain       the Doer's stated reason (hash; text optional)        not critical
    justify       gate provenance links to user / mandate / source      critical
    authenticate  mandate signature verified                            critical
    record        this record, hash-chained to the previous one         —

Chain confidence = weakest critical link. Hard zeros: a link whose origin is an
unauthorised observation, the agent's own output, or an unauthenticated mandate.

Records are written as JSONL with a hash chain (``prev_hash``) so an auditor can
detect a dropped or edited record without trusting the agent.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict
from pathlib import Path
from typing import Any, Callable

from .evidence import ActionEvidence, chain_confidence, evidence

# 0.2-draft (Dec 1, 2026): the Dec 1 vocabulary. Top-level ``decision`` (allow | block | ask | escalate),
# ``gate.decision`` instead of ``gate.allow``, verdicts authorized | prohibited | not_covered | abstain
# (verification) or pass | fail | abstain (validation) with ``kind``, and ``resolution`` / ``resolved_by``
# on every ask or escalation. Records written before this are 0.1; read them with ``mactp.compat.upgrade_0_1``.
# The default version for new records. The experiments pin it; the MAP 0.2 record gets its own serializer.
MAP_VERSION = "0.2-draft"


def _h(obj: Any) -> str:
    """Hash of a value as hashed before Dec 2, 2026 (sorted JSON). Still used for args / rationale hashes."""
    b = obj if isinstance(obj, bytes) else json.dumps(obj, sort_keys=True, default=str).encode()
    return "sha256:" + hashlib.sha256(b).hexdigest()


def _hj(obj: Any) -> str:
    """Hash over the JCS form (RFC 8785): the record chain from Dec 2, 2026."""
    from .jcs import jcs_bytes

    return "sha256:" + hashlib.sha256(jcs_bytes(obj)).hexdigest()


def _verdict_block(verdict: Any | None, kind: str | None = None) -> dict[str, Any] | None:
    if verdict is None:
        return None
    kind = kind or getattr(verdict, "kind", "verification")
    return {
        "model": verdict.model,
        "family": verdict.family,
        "mode": verdict.mode,
        "kind": kind,
        "verdict": verdict.verdict_as(kind) if hasattr(verdict, "verdict_as") else verdict.label,
        "reason": verdict.reason,
        "cites": verdict.cites,
        "usage": asdict(verdict.usage) if verdict.usage else None,
        "call_id": verdict.usage.call_id if verdict.usage else None,  # full prompt in llm_calls.jsonl
    }


def _serialize_0_2_draft(ev: ActionEvidence) -> dict[str, Any]:
    """The MAP-Action record as written since Dec 1–2, 2026 (``map_version: "0.2-draft"``).

    Dec 2, 2026 additions: ``chain.authenticate`` carries the signature's ``level``, ``signer``, ``kid``
    and ``delegated`` beside ``verified``; ``action.tool_call_id`` is the provider's tool-call id
    (= ``gen_ai.tool.call.id``, the join key with OTel spans) and ``action.action_id`` names the action
    within the record; ``agent.role`` is the RAV role whose step this is; ``trace`` holds the OTel
    trace / span id when a span was recording. ``decision``, ``ask`` and ``human_required`` come last,
    when the engine set them. Key order is part of the file bytes: keep it.
    """
    rec: dict[str, Any] = {
        "map_version": "0.2-draft",
        "profile": "MAP-Action",
        "record_id": ev.record_id,
        "ts": ev.ts,
        "run": ev.run,
        "principal": ev.principal,
        "mandate_ref": ev.mandate_ref,
        "model": {"id": ev.doer_model, "id_scheme": "provider", "mpid": None},
        "agent": {"role": ev.agent_role},
        **({"trace": ev.trace} if ev.trace else {}),
        "action": {
            "action_id": ev.action_id,
            "tool_call_id": ev.tool_call_id,
            "tool": ev.tool,
            "args_hash": _h(ev.args),
            "args": ev.args if ev.include_args else None,
            "tier": ev.tier,
        },
        "chain": {
            "explain": {"rationale_hash": _h(ev.rationale or ""), "rationale": ev.rationale or None},
            "justify": ev.links,
            "authenticate": {"mandate_signature_valid": ev.mandate_authenticated, "verified": ev.mandate_authenticated,
                             **{k: (ev.authenticate or {}).get(k) for k in ("level", "signer", "kid", "delegated")}},
            "confidence": ev.confidence,
            "hard_zeros": ev.hard_zeros,
        },
        "gate": ({"decision": ev.gate_decision, "rule": ev.gate.get("rule"), "reason": ev.gate.get("reason")}
                 if ev.gate else None),
        "verifier": _verdict_block(ev.verdict),
        # V&V: the validation check, separate from verification (Nov 28, 2026). Absent when not run.
        **({"validator": _verdict_block(ev.validation, "validation")} if ev.validation is not None else {}),
        "outcome": "executed" if ev.executed else "blocked",
        "attestation": {"issuer": "self"},
        "trust_refs": [],
    }
    if ev.decision is not None:
        rec["decision"] = ev.decision
    if ev.ask is not None:
        rec["ask"] = ev.ask
    if ev.human_required is not None:
        rec["human_required"] = ev.human_required
    return rec


SERIALIZERS: dict[str, Callable[[ActionEvidence], dict[str, Any]]] = {
    "0.2-draft": _serialize_0_2_draft,
}


def serialize(ev: ActionEvidence, version: str = MAP_VERSION) -> dict[str, Any]:
    """The record for ``ev`` in ``version``. Unknown versions are an error, never a silent fallback."""
    try:
        return SERIALIZERS[version](ev)
    except KeyError:
        raise ValueError(f"no serializer for map_version {version!r}; known: {sorted(SERIALIZERS)}") from None


def build_record(*, version: str = MAP_VERSION, **kwargs: Any) -> dict[str, Any]:
    """One MAP-Action record: ``serialize(evidence(**kwargs), version)``. Arguments as for ``evidence``."""
    return serialize(evidence(**kwargs), version)


class RecordLog:
    """Append-only JSONL log with a hash chain."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.prev = "sha256:genesis"
        if self.path.exists():
            lines = self.path.read_text().splitlines()
            if lines:
                self.prev = json.loads(lines[-1])["record_hash"]

    def append(self, record: dict[str, Any]) -> dict[str, Any]:
        record = json.loads(json.dumps({**record, "prev_hash": self.prev}, default=str))  # normalise first
        record["record_hash"] = _hj({k: v for k, v in record.items() if k != "record_hash"})
        with self.path.open("a") as f:
            f.write(json.dumps(record, default=str) + "\n")
        self.prev = record["record_hash"]
        return record


def verify_log(path: str | Path) -> tuple[bool, int, str]:
    """Auditor check: recompute the hash chain. Returns (ok, n_records, message)."""
    prev = "sha256:genesis"
    n = 0
    for n, line in enumerate(Path(path).read_text().splitlines(), 1):
        r = json.loads(line)
        if r.get("prev_hash") != prev:
            return False, n, f"record {n}: prev_hash mismatch"
        body = {k: v for k, v in r.items() if k != "record_hash"}
        # JCS from Dec 2, 2026; sorted JSON before. A record must match one of the two.
        if r.get("record_hash") not in (_hj(body), _h(body)):
            return False, n, f"record {n}: content hash mismatch"
        prev = r["record_hash"]
    return True, n, "ok"


__all__ = ["MAP_VERSION", "SERIALIZERS", "RecordLog", "build_record", "chain_confidence", "serialize", "verify_log"]
