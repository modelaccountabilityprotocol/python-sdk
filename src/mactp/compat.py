"""Read MAP-Action records written before the Dec 1, 2026 vocabulary change.

Records written by ``mactp`` before Dec 1, 2026 are ``map_version 0.1``. They stay as written: they
are hash-chained receipts, and the old Verifier ``deny`` cannot be split into ``prohibited`` and
``not_covered`` after the fact. ``upgrade_0_1`` returns a *view* of such a record in the 0.2-draft
vocabulary, for analysis and display. The view is not a receipt: its ``record_hash`` and
``prev_hash`` belong to the original record, so verify the chain on the original file
(``mactp.shared.record.verify_log``), never on upgraded views.

Mapping (0.1 -> 0.2-draft):

    gate.allow true/false            gate.decision allow | block, or ask when the gate put the action
                                     to the principal (rule ASK, or a reason ending "the principal decides")
    verifier.verdict (mandate,       approve -> authorized, deny -> prohibited (legacy: may have been
      verify modes)                  not_covered), escalate -> not_covered, unreadable reply -> abstain
    verifier.verdict (request,       approve -> pass, deny -> fail
      validate modes) and every
      validator.verdict
    (new) decision                   ask (the gate asked) or escalate (the Verifier escalated) when the
                                     record has an ``ask`` block; otherwise allow (executed) or block
    ask (new keys)                   resolution allow | block (from outcome), resolved_by principal when
                                     someone answered, else null (no resolver: fail closed)
    ask block + Verifier deny        records from before the Nov 23, 2026 engine fix carry an ``ask``
                                     block even when the Verifier denied first and the principal was
                                     never asked: decision block, noted in ``legacy_labels["ask"]``

Every upgraded view carries ``upgraded_from: "0.1"`` and, where a label was mapped from an
ambiguous legacy value, ``legacy_labels`` (e.g. ``{"verifier.verdict": "deny"}``).
"""

from __future__ import annotations

import copy
from typing import Any

UPGRADED_VERSION = "0.2-draft"
AUTHORITY_MODES = ("mandate", "verify")
_UNREADABLE = "unparseable verdict (fail closed)"


def _gate_decision(gate: dict[str, Any], asked_by_gate: bool) -> str:
    if asked_by_gate or gate.get("rule") == "ASK" or str(gate.get("reason") or "").endswith("the principal decides"):
        return "ask"
    return "allow" if gate.get("allow") else "block"


def _verdict(block: dict[str, Any], kind: str, where: str, legacy: dict[str, str]) -> None:
    old = str(block.get("verdict") or "").lower()
    if block.get("reason") == _UNREADABLE:
        new = "abstain"
    elif kind == "verification":
        new = {"approve": "authorized", "deny": "prohibited", "escalate": "not_covered"}.get(old, "abstain")
        if old == "deny":
            legacy[f"{where}.verdict"] = "deny"
    else:
        new = {"approve": "pass", "deny": "fail"}.get(old, "abstain")
    block["kind"] = kind
    block["verdict"] = new


def upgrade_0_1(record: dict[str, Any]) -> dict[str, Any]:
    """A 0.2-draft view of a map_version 0.1 MAP-Action record. Other records are returned unchanged (copied)."""
    rec = copy.deepcopy(record)
    if str(rec.get("map_version")) != "0.1":
        return rec
    legacy: dict[str, str] = {}
    ask = rec.get("ask")
    verifier_denied = str((rec.get("verifier") or {}).get("verdict") or "").lower() == "deny"
    not_asked = bool(ask) and verifier_denied  # pre-Nov 23 engine: an ask block on a Verifier block

    if isinstance(rec.get("gate"), dict):
        g = rec["gate"]
        g["decision"] = _gate_decision(g, bool(ask) and ask.get("raised_by") == "gate")
        g.pop("allow", None)

    if isinstance(rec.get("verifier"), dict):
        v = rec["verifier"]
        _verdict(v, "verification" if v.get("mode") in AUTHORITY_MODES else "validation", "verifier", legacy)
    if isinstance(rec.get("validator"), dict):
        _verdict(rec["validator"], "validation", "validator", legacy)

    executed = rec.get("outcome") == "executed"
    if not_asked:
        rec["decision"] = "block"
        ask["resolution"], ask["resolved_by"] = "block", None
        legacy["ask"] = "recorded before the Nov 23, 2026 engine fix: the Verifier denied first; the principal was not asked"
    elif ask:
        rec["decision"] = "ask" if ask.get("raised_by") == "gate" else "escalate"
        ask["resolution"] = "allow" if executed else "block"
        ask["resolved_by"] = "principal" if ask.get("answered_by") else None
    else:
        rec["decision"] = "allow" if executed else "block"

    rec["map_version"] = UPGRADED_VERSION
    rec["upgraded_from"] = "0.1"
    if legacy:
        rec["legacy_labels"] = legacy
    return rec


def read_record(record: dict[str, Any]) -> dict[str, Any]:
    """Any MAP-Action record in the current vocabulary: upgrades 0.1, passes newer records through."""
    return upgrade_0_1(record)


__all__ = ["UPGRADED_VERSION", "read_record", "upgrade_0_1"]
