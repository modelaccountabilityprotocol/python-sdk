"""What a MAP 0.2 record writes inline (spec §4.6, Dec 30, 2026).

A redaction policy decides, at write time, which content is written inline and which only as its hash:
argument values (all, or named arguments), rationale text, chunk text and outcome content. The recorder's
configuration sets it; a standing mandate's ``record.omit`` can only tighten it. Hashes, sizes and selectors
are always written, so anyone holding the content can check it; a record that leaves anything out sets
``redacted: true`` and lists JSON Pointers in ``omitted``. The digest covers the record as written.

    Redaction(arguments={"iban", "card_number"})         # these values never reach the log
    Redaction(omit={"argument_values", "rationale_text"}) # no argument values or rationales at all
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any

OMIT = ("chunk_text", "argument_values", "outcome_content", "rationale_text", "claim_text")


@dataclass(frozen=True)
class Redaction:
    omit: frozenset[str] = frozenset()  # values from OMIT (the mandate's record.omit vocabulary)
    arguments: frozenset[str] = frozenset()  # argument names whose values are never written inline
    max_inline: int | None = 65536  # outcome content longer than this (JSON text) is left out

    def __post_init__(self) -> None:
        object.__setattr__(self, "omit", frozenset(self.omit))
        object.__setattr__(self, "arguments", frozenset(self.arguments))
        bad = set(self.omit) - set(OMIT)
        if bad:
            raise ValueError(f"unknown redaction field(s) {sorted(bad)}; use {list(OMIT)}")

    def tightened(self, *mandates: Any) -> "Redaction":
        """This policy with each mandate's ``record.omit`` added (a mandate never loosens it)."""
        extra = {x for m in mandates if m is not None for x in ((getattr(m, "record", None) or {}).get("omit") or [])}
        return replace(self, omit=self.omit | (extra & set(OMIT))) if extra - self.omit else self

    @property
    def outcome_content(self) -> bool:
        return "outcome_content" not in self.omit


def _mark(rec: dict[str, Any], pointers: list[str]) -> None:
    if pointers:
        rec["redacted"] = True
        rec["omitted"] = list(dict.fromkeys([*(rec.get("omitted") or []), *pointers]))


def redact_call(rec: dict[str, Any], policy: Redaction) -> dict[str, Any]:
    """Apply ``policy`` to a call record before it is written (in place; returns it). An argument whose value
    is left out also loses the text of the excerpt chunks that are its authority, which hold the same value."""
    out: list[str] = []
    hidden_ids: set[str] = set()
    for ai, a in enumerate(rec.get("actions") or []):
        args = a.get("arguments") or []
        if "argument_values" in policy.omit:
            if any("value" in x for x in args):
                out.append(f"/actions/{ai}/arguments/*/value")
            for x in args:
                x.pop("value", None)
                hidden_ids.add(x["argument_id"])
        else:
            for i, x in enumerate(args):
                if x.get("name") in policy.arguments and "value" in x:
                    del x["value"]
                    out.append(f"/actions/{ai}/arguments/{i}/value")
                    hidden_ids.add(x["argument_id"])
        r = a.get("rationale")
        if "rationale_text" in policy.omit and isinstance(r, dict) and "text" in r:
            del r["text"]
            out.append(f"/actions/{ai}/rationale/text")
    chunks = rec.get("chunks") or []
    if "chunk_text" in policy.omit:
        if any("text" in c for c in chunks):
            out.append("/chunks/*/text")
        for c in chunks:
            c.pop("text", None)
    elif hidden_ids:
        tied = {e["chunk_id"] for e in rec.get("evidence") or [] if e.get("argument_id") in hidden_ids}
        for i, c in enumerate(chunks):
            if c.get("chunk_id") in tied and "text" in c:
                del c["text"]
                out.append(f"/chunks/{i}/text")
    _mark(rec, out)
    return rec


__all__ = ["OMIT", "Redaction", "redact_call"]
