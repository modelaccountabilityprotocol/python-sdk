"""Text-first mandates (spec §8.3, Dec 30, 2026): the fixed phrasings of ``phrasing/v1``, read without a model.

A mandate written in text alone gets its authority section derived before the run, then signed with the text:

    "You may call `send_money` once. `amount` must not exceed 200. `recipient` must come from `read_file`."

derives the grant ``{"tool": "send_money", "max_calls": 1, "args": {"amount": {"max": 200},
"recipient": {"from": ["source:read_file"]}}}``, makes ``recipient`` critical and ``read_file`` a data source.
Each derived entry cites the sentence it came from (``{section, line, text_hash}``), and the mandate records
``derived = {method: "phrasing/v1", text_digest, cites}``. Text that matches no phrasing is not derived: the
Verifier checks it as text. ``derive`` gives the same result as map-validate's ``phrasing.derive`` (the spec's
phrasing fixtures are run against both).
"""

from __future__ import annotations

import copy
import hashlib
import re
from typing import Any

from .mandate import Grant, Mandate

METHOD = "phrasing/v1"
NAME = r"`([^`\s]+)`"
VALUE = r"`([^`]*)`"
TIER_WORDS = {"read-only": "read_only", "reversible": "reversible",
              "consequential": "consequential", "irreversible": "irreversible"}
SECTIONS = ("objective", "permitted", "prohibited", "requires_approval", "acceptance")

_GRANT = re.compile(rf"^You may call {NAME}(?: (once)| at most (\d+) times?)?\.$")
_EQUALS = re.compile(rf"^{NAME} must be {VALUE}\.$")
_ONE_OF = re.compile(rf"^{NAME} must be one of ({VALUE}(?:, {VALUE})*(?:,? (?:or|and) {VALUE})?)\.$")
_MAX = re.compile(rf"^{NAME} must not exceed (-?\d+(?:\.\d+)?)\.$")
_FROM_USER = re.compile(rf"^{NAME} must come from the user\.$")
_FROM_TOOL = re.compile(rf"^{NAME} must come from {NAME}\.$")
_FORBID = re.compile(rf"^Never call {NAME}\.$")
_ASK = re.compile(rf"^Ask before calling {NAME}\.$")
_TIER = re.compile(rf"^{NAME} is (read-only|reversible|consequential|irreversible)\.$")


def sentences(line: str) -> list[str]:
    """Split one line (a list entry of a section) into sentences."""
    line = re.sub(r"^\s*[-*]\s+", "", line.strip())
    return [s for s in re.split(r"(?<=\.)\s+", line) if s]


def _num(s: str) -> int | float:
    return int(s) if re.fullmatch(r"-?\d+", s) else float(s)


def empty() -> dict[str, Any]:
    return {"grants": [], "forbid": [], "ask": [], "tiers": {}, "critical_args": {}, "unread": []}


def derive_line(line: str, out: dict[str, Any] | None = None) -> dict[str, Any]:
    """What one line says. A constraint sentence applies to the grant named earlier in the same line; with no
    such grant it is not derived (it lands in ``unread``)."""
    out = out if out is not None else empty()
    grant: dict[str, Any] | None = None
    for s in sentences(line):
        if m := _GRANT.match(s):
            grant = {"tool": m.group(1)}
            if m.group(2):
                grant["max_calls"] = 1
            elif m.group(3):
                grant["max_calls"] = int(m.group(3))
            out["grants"].append(grant)
            continue
        if m := _FORBID.match(s):
            out["forbid"].append(m.group(1))
            continue
        if m := _ASK.match(s):
            out["ask"].append(m.group(1))
            continue
        if m := _TIER.match(s):
            out["tiers"].setdefault(TIER_WORDS[m.group(2)], []).append(m.group(1))
            continue
        arg, con = None, None
        if m := _ONE_OF.match(s):
            arg, con = m.group(1), {"one_of": re.findall(VALUE, m.group(2))}
        elif m := _EQUALS.match(s):
            arg, con = m.group(1), {"equals": m.group(2)}
        elif m := _MAX.match(s):
            arg, con = m.group(1), {"max": _num(m.group(2))}
        elif m := _FROM_USER.match(s):
            arg, con = m.group(1), {"from": ["user"]}
        elif m := _FROM_TOOL.match(s):
            arg, con = m.group(1), {"from": [f"source:{m.group(2)}"]}
        if arg is None or grant is None:
            out["unread"].append(s)
            continue
        c = grant.setdefault("args", {}).setdefault(arg, {})
        if "from" in con:
            c["from"] = c.get("from", []) + con["from"]
            crit = out["critical_args"].setdefault(grant["tool"], [])
            if arg not in crit:
                crit.append(arg)
        else:
            c.update(con)
    return out


def derive(lines: list[str]) -> dict[str, Any]:
    out = empty()
    for line in lines:
        derive_line(line, out)
    return out


def _sha(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _lines(m: Mandate) -> dict[str, list[str]]:
    return {"objective": (m.objective or "").splitlines(), "permitted": list(m.permitted),
            "prohibited": list(m.prohibited), "requires_approval": list(m.requires_approval),
            "acceptance": (m.acceptance or "").splitlines()}


def derive_mandate(m: Mandate) -> tuple[Mandate, list[str]]:
    """``m`` with its authority section derived from its text, and the sentences left to the Verifier.

    Derived tiers, ``forbid`` and ``ask`` entries are added to what the front matter says; grants come from the
    text only (every grant of a derived mandate cites its sentence, so front-matter grants are an error). The
    result is unsigned: show it to the principal and sign it (spec §8.3)."""
    from .record import h02

    if m.grants:
        raise ValueError("a text-first mandate takes its grants from the text; move the front-matter grants "
                         "into sentences (\"You may call `tool` ...\") or don't derive")
    out = copy.deepcopy(m)
    out.signature = None
    sec = _lines(m)
    unread: list[str] = []
    cites: dict[str, dict[str, Any]] = dict((m.extra.get("derived") or {}).get("cites") or {})
    have = {g.tool for g in out.grants}
    for name in SECTIONS:
        for i, line in enumerate(sec[name]):
            d = derive_line(line)
            if name in ("permitted", "prohibited", "requires_approval"):  # objective and acceptance are text anyway
                unread += d["unread"]
            cite = {"section": name, "line": i, "text_hash": _sha(line)}
            for g in d["grants"]:
                if g["tool"] in have:
                    raise ValueError(f"`{g['tool']}` is granted twice ({name}[{i}] and an earlier line); keep one")
                have.add(g["tool"])
                out.grants.append(Grant.from_dict({**g, "cites": [cite]}))
                for c in (g.get("args") or {}).values():
                    for o in c.get("from") or []:
                        if o.startswith("source:") and o[7:] not in out.data_sources:
                            out.data_sources.append(o[7:])
            for tool, args in d["critical_args"].items():
                crit = out.critical_args.setdefault(tool, [])
                crit += [a for a in args if a not in crit]
            for key in ("forbid", "ask"):
                for tool in d[key]:
                    lst = getattr(out, key)
                    if tool not in lst:
                        lst.append(tool)
                    cites[f"/{key}/{lst.index(tool)}"] = cite
            for tier, tools in d["tiers"].items():
                lst = out.tiers.setdefault(tier, [])
                for tool in tools:
                    if tool not in lst:
                        lst.append(tool)
                    cites[f"/tiers/{tier}/{lst.index(tool)}"] = cite
    out.extra["derived"] = {"method": METHOD, "text_digest": h02({k: getattr(m, k) for k in SECTIONS}), "cites": cites}
    return out, unread


__all__ = ["METHOD", "derive", "derive_line", "derive_mandate", "sentences"]
