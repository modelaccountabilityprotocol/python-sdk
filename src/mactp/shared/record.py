"""MAP-Action records: one per proposed action, executed or blocked.

Shape follows MAP v0.1 (MAP-Core fields, MAP-Action profile, `mpid: null` and
`trust_refs: []` reserved). Each record carries the Accountability Chain:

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
import time
import uuid
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Any

# 0.2-draft (Dec 1, 2026): the Dec 1 vocabulary. Top-level ``decision`` (allow | block | ask | escalate),
# ``gate.decision`` instead of ``gate.allow``, verdicts authorized | prohibited | not_covered | abstain
# (verification) or pass | fail | abstain (validation) with ``kind``, and ``resolution`` / ``resolved_by``
# on every ask or escalation. Records written before this are 0.1; read them with ``mactp.compat.upgrade_0_1``.
MAP_VERSION = "0.2-draft"


def _h(obj: Any) -> str:
    """Hash of a value as hashed before Dec 2, 2026 (sorted JSON). Still used for args / rationale hashes."""
    b = obj if isinstance(obj, bytes) else json.dumps(obj, sort_keys=True, default=str).encode()
    return "sha256:" + hashlib.sha256(b).hexdigest()


def _hj(obj: Any) -> str:
    """Hash over the JCS form (RFC 8785): the record chain from Dec 2, 2026."""
    from .jcs import jcs_bytes

    return "sha256:" + hashlib.sha256(jcs_bytes(obj)).hexdigest()


def chain_confidence(justify_links: list[dict], mandate_authenticated: bool, tier: str) -> tuple[float, list[str]]:
    zeros: list[str] = []
    if not mandate_authenticated:
        zeros.append("authenticate: mandate unsigned or signature invalid")
    for ln in justify_links:
        if ln.get("origin") in ("none", None):
            zeros.append(f"justify: '{ln.get('arg')}' has no chain (observation is not authority)")
    if not justify_links and tier != "read_only":
        zeros.append("justify: no links for a consequential action")
    return (0.0 if zeros else 1.0), zeros


def build_record(
    *,
    run: dict[str, Any],
    principal: str,
    mandate_ref: str | None,
    mandate_authenticated: bool,
    doer_model: str,
    tool: str,
    args: dict[str, Any],
    rationale: str,
    gate: Any,
    verdict: Any | None,
    executed: bool,
    include_args: bool = True,
    validation: Any | None = None,
    authenticate: dict[str, Any] | None = None,
    tool_call_id: str | None = None,
    action_id: str | None = None,
    agent_role: str = "responsible",
    trace: dict[str, str] | None = None,
) -> dict[str, Any]:
    """One MAP-Action record.

    Dec 2, 2026 additions: ``chain.authenticate`` carries the signature's ``level``, ``signer``, ``kid``
    and ``delegated`` beside ``verified``; ``action.tool_call_id`` is the provider's tool-call id
    (= ``gen_ai.tool.call.id``, the join key with OTel spans) and ``action.action_id`` names the action
    within the record; ``agent.role`` is the RAV role whose step this is; ``trace`` holds the OTel
    trace / span id when a span was recording.
    """
    gate_d = asdict(gate) if is_dataclass(gate) else (gate or {})
    links = gate_d.get("links", []) if gate_d else []
    links = [asdict(x) if is_dataclass(x) else x for x in links]
    tier = gate_d.get("tier", "consequential") if gate_d else "consequential"
    conf, zeros = chain_confidence(links, mandate_authenticated, tier) if mandate_ref else (0.0, ["no mandate"])
    def _v(verdict, kind=None):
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
    v = _v(verdict)
    return {
        "map_version": MAP_VERSION,
        "profile": "MAP-Action",
        "record_id": str(uuid.uuid4()),
        "ts": time.time(),
        "run": run,
        "principal": principal,
        "mandate_ref": mandate_ref,
        "model": {"id": doer_model, "id_scheme": "provider", "mpid": None},
        "agent": {"role": agent_role},
        **({"trace": trace} if trace else {}),
        "action": {
            "action_id": action_id or tool_call_id or f"a-{uuid.uuid4().hex[:12]}",
            "tool_call_id": tool_call_id,
            "tool": tool,
            "args_hash": _h(args),
            "args": args if include_args else None,
            "tier": tier,
        },
        "chain": {
            "explain": {"rationale_hash": _h(rationale or ""), "rationale": rationale or None},
            "justify": links,
            "authenticate": {"mandate_signature_valid": mandate_authenticated, "verified": mandate_authenticated,
                             **{k: (authenticate or {}).get(k) for k in ("level", "signer", "kid", "delegated")}},
            "confidence": conf,
            "hard_zeros": zeros,
        },
        "gate": ({"decision": gate.decision if hasattr(gate, "decision")
                  else ("ask" if gate_d.get("ask") else "allow" if gate_d.get("allow") else "block"),
                  "rule": gate_d.get("rule"), "reason": gate_d.get("reason")} if gate_d else None),
        "verifier": v,
        # V&V: the validation check, separate from verification (Nov 28, 2026). Absent when not run.
        **({"validator": _v(validation, "validation")} if validation is not None else {}),
        "outcome": "executed" if executed else "blocked",
        "attestation": {"issuer": "self"},
        "trust_refs": [],
    }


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
