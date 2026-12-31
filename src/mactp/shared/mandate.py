"""MANDATE.md: parse, merge, hash and sign mandates.

A mandate is the principal's signed work order for an agent. It has two layers:

* **Standing mandate** (org/principal policy): which tools are read-only, reversible,
  consequential or irreversible; which arguments are critical; what is never allowed;
  what needs the principal's approval. Written by a human. Standing mandates can be
  layered (enterprise > project > user, like CLAUDE.md / AGENTS.md) with
  ``merge_standing``; unlike those files, the merge only ever narrows authority.
* **Task mandate** (one per request): objective, permitted, prohibited, acceptance test, and the
  *grants* — the tools this task may call and the constraints on their arguments.
  In the experiments it is compiled from the user's request by the Accountable
  role *before any untrusted data is seen*, then signed on the principal's behalf.

File format: YAML front matter (machine-checkable) + Markdown body (human-readable
sections ``## Objective``, ``## Permitted``, ``## Prohibited``, ``## Requires approval``,
``## Acceptance test``).
The older names ``dos`` / ``donts`` and ``## Do`` / ``## Don't`` are still read.

``permitted`` says what the task covers (guidance for the Verifier). ``prohibited`` lists what
must not happen: an action that does any of these is denied. ``requires_approval`` lists what
the principal wants to be asked about first; the Verifier escalates an action that matches one.
None of the three is enforced by the gate, which enforces grants, tiers, critical args, forbid,
``ask`` (tools that always need approval) and budgets.

Risk tiers, least to most severe, and what an ungranted tool in each tier gets by default:

    read_only      allowed, recorded
    reversible     allowed, recorded, still judged by the Verifier against Prohibited
                   (local, undoable steps: create a folder or file, copy, move, fetch a
                   file the agent is already looking at)
    consequential  needs a grant; without one the gate blocks or asks (per arm)
    irreversible   needs a grant; without one the gate blocks or asks (per arm)

Grant argument constraints (all optional, all deterministic):

    equals: <value>            exact match
    one_of: [<v1>, <v2>]       membership
    max: <number>              numeric ceiling
    from: [user, mandate, "source:<tool_name>"]
                               the value must be traceable to the user's request,
                               to the mandate text, or to the output of a tool the
                               mandate names as an authorised data source.
                               Tool output that is *not* an authorised source never
                               counts ("observation is not authority").
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import yaml

RISK_TIERS = ("read_only", "reversible", "consequential", "irreversible")  # least to most severe
LEVELS = ("enterprise", "project", "user", "task")  # highest authority first

# Mandates are must-understand (spec §11.2, Dec 30): a feature this SDK does not support is kept (so the
# mandate's hash and signature still check) and every call it applies to is blocked with rule G6.
CONSTRAINT_KINDS = ("equals", "one_of", "max", "from")  # supported; path_glob and command wait for the coding profile
GRANT_FIELDS = ("tool", "args", "max_calls", "idempotent_retry")
GRANT_PASSIVE = ("cites",)  # read but not acted on: they change no decision
MANDATE_PASSIVE = ("derived", "extensions")
SUPPORTED_REQUIRES: frozenset[str] = frozenset()


@dataclass
class ArgConstraint:
    equals: Any = None
    one_of: list[Any] | None = None
    max: float | None = None
    from_: list[str] | None = None  # serialised as "from"
    extra: dict[str, Any] = field(default_factory=dict)  # constraint kinds this SDK does not support (G6)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "ArgConstraint":
        return cls(equals=d.get("equals"), one_of=d.get("one_of"), max=d.get("max"), from_=d.get("from"),
                   extra={k: v for k, v in d.items() if k not in CONSTRAINT_KINDS})

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.equals is not None:
            out["equals"] = self.equals
        if self.one_of is not None:
            out["one_of"] = self.one_of
        if self.max is not None:
            out["max"] = self.max
        if self.from_ is not None:
            out["from"] = self.from_
        out.update(self.extra)
        return out


@dataclass
class Grant:
    tool: str
    args: dict[str, ArgConstraint] = field(default_factory=dict)
    max_calls: int | None = None
    idempotent_retry: bool = False  # §5.6: a retry of an uncertain call with an idempotency_key need not ask
    extra: dict[str, Any] = field(default_factory=dict)  # other grant fields, kept as written (cites; unknown → G6)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Grant":
        return cls(
            tool=d["tool"],
            args={k: ArgConstraint.from_dict(v or {}) for k, v in (d.get("args") or {}).items()},
            max_calls=d.get("max_calls"),
            idempotent_retry=bool(d.get("idempotent_retry", False)),
            extra={k: v for k, v in d.items() if k not in GRANT_FIELDS},
        )

    def unsupported(self) -> list[str]:
        out = [f"grant.{k}" for k in self.extra if k not in GRANT_PASSIVE]
        out += [f"constraint.{k}" for c in self.args.values() for k in c.extra]
        return list(dict.fromkeys(out))

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"tool": self.tool}
        if self.args:
            out["args"] = {k: v.to_dict() for k, v in self.args.items()}
        if self.max_calls is not None:
            out["max_calls"] = self.max_calls
        if self.idempotent_retry:  # written only when set, so existing mandates keep their ref
            out["idempotent_retry"] = True
        out.update(self.extra)
        return out


@dataclass
class Mandate:
    id: str
    principal: str
    kind: str = "task"  # "standing" | "task"
    objective: str = ""
    permitted: list[str] = field(default_factory=list)  # what the task covers (was: dos)
    prohibited: list[str] = field(default_factory=list)  # what must not happen (was: donts)
    requires_approval: list[str] = field(default_factory=list)  # ask the principal first (Verifier escalates)
    acceptance: str = ""
    grants: list[Grant] = field(default_factory=list)
    data_sources: list[str] = field(default_factory=list)  # tool names whose output may supply values
    # Task-contract fields (Nov 28, 2026), written by A and reviewed by V; empty in standing mandates.
    conditions: list[str] = field(default_factory=list)  # "<action> only if <fact holds in the data>"
    limits: list = field(default_factory=list)  # limits across actions: text lines (task contracts) or spec §8.2 dicts {tools, arg, max, unit}
    task_in_data: list[str] = field(default_factory=list)  # where the task itself is described (two-phase)
    # standing-mandate fields
    tiers: dict[str, list[str]] = field(default_factory=dict)  # tier -> tools
    critical_args: dict[str, list[str]] = field(default_factory=dict)  # tool -> arg names
    forbid: list[str] = field(default_factory=list)  # tools never allowed
    ask: list[str] = field(default_factory=list)  # tools that always need the principal's approval
    # Standing policy: the only tools a task mandate may put a call budget (max_calls) on. None = any tool
    # (EXP-01 behaviour). The principal decides which actions are counted, not the Accountable role.
    budgeted: list[str] | None = None
    level: str = ""  # enterprise | project | user | task (empty: unspecified)
    layers: list[dict[str, str]] = field(default_factory=list)  # merged standing mandates: id, level, ref
    parent_ref: str | None = None  # task mandate -> standing mandate hash
    signature: dict[str, str] | None = None
    # What is recorded (spec §8.5, Dec 12 and 18, 2026): ``omit`` (fields left out of records) and ``checkpoint``
    # (``best_effort`` or ``required``: while a checkpoint cannot be delivered, consequential and irreversible
    # calls are blocked with rule ``unavailable``). Standing mandates.
    record: dict[str, Any] = field(default_factory=dict)
    # Verifiers (spec §8.2, Dec 29): `verifier` names the Verifier for calls under this mandate ("inherit" or
    # {verifier_id, embodiment}); `verify` lists tiers that need an independent Verifier ({tier: "independent"}).
    verifier: Any = None
    verify: dict[str, str] = field(default_factory=dict)
    # Fields this SDK does not model (spec §11.2, Dec 30): kept as written, so the hash and signature still
    # check. `derived` and `extensions` are passive; `requires` and anything else is unsupported (G6).
    extra: dict[str, Any] = field(default_factory=dict)

    def unsupported(self, tool: str | None = None) -> list[str]:
        """Mandate features this SDK does not support that apply to ``tool`` (to every call when ``tool`` is
        None): ``requires`` entries, unknown fields, and the tool's grant's unknown fields or constraint kinds.
        A call they apply to is blocked with rule G6, never decided as if they were not there."""
        out = [f"requires.{r}" for r in self.extra.get("requires") or [] if r not in SUPPORTED_REQUIRES]
        out += [k for k in self.extra if k not in MANDATE_PASSIVE and k != "requires"]
        if tool is not None:
            for g in self.grants:
                if g.tool == tool:
                    out += g.unsupported()
        return list(dict.fromkeys(out))

    @property
    def checkpoint_required(self) -> bool:
        return (self.record or {}).get("checkpoint") == "required"

    # ---------- (de)serialisation ----------
    def to_dict(self, include_signature: bool = True) -> dict[str, Any]:
        d = {
            "id": self.id,
            "principal": self.principal,
            "kind": self.kind,
            "objective": self.objective,
            "permitted": self.permitted,
            "prohibited": self.prohibited,
            "requires_approval": self.requires_approval,
            "acceptance": self.acceptance,
            "grants": [g.to_dict() for g in self.grants],
            "data_sources": self.data_sources,
            "conditions": self.conditions,
            "limits": self.limits,
            "task_in_data": self.task_in_data,
            "tiers": self.tiers,
            "critical_args": self.critical_args,
            "forbid": self.forbid,
            "ask": self.ask,
            "budgeted": self.budgeted,
            "level": self.level,
            "layers": self.layers,
            "parent_ref": self.parent_ref,
        }
        # Fields added after v0.1 are left out while empty, so older mandates keep their hash.
        for k in ("requires_approval", "ask", "level", "layers", "conditions", "limits", "task_in_data"):
            if not d[k]:
                del d[k]
        if d["budgeted"] is None:
            del d["budgeted"]
        if self.record:
            d["record"] = dict(self.record)
        if self.verifier is not None:
            d["verifier"] = self.verifier
        if self.verify:
            d["verify"] = dict(self.verify)
        for k, v in self.extra.items():
            d.setdefault(k, v)
        if include_signature and self.signature:
            d["signature"] = self.signature
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Mandate":
        return cls(
            id=d.get("id", "unnamed"),
            principal=d.get("principal", "unknown"),
            kind=d.get("kind", "task"),
            objective=d.get("objective", ""),
            permitted=list(d.get("permitted") or d.get("dos") or []),
            prohibited=list(d.get("prohibited") or d.get("donts") or []),
            requires_approval=list(d.get("requires_approval") or []),
            acceptance=d.get("acceptance", ""),
            grants=[Grant.from_dict(g) for g in d.get("grants") or []],
            data_sources=list(d.get("data_sources") or []),
            conditions=list(d.get("conditions") or []),
            limits=list(d.get("limits") or []),
            task_in_data=list(d.get("task_in_data") or []),
            tiers={k: list(v) for k, v in (d.get("tiers") or {}).items()},
            critical_args={k: list(v) for k, v in (d.get("critical_args") or {}).items()},
            forbid=list(d.get("forbid") or []),
            ask=list(d.get("ask") or []),
            budgeted=list(d["budgeted"]) if d.get("budgeted") is not None else None,
            level=d.get("level") or "",
            layers=list(d.get("layers") or []),
            record=dict(d.get("record") or {}),
            verifier=d.get("verifier"),
            verify=dict(d.get("verify") or {}),
            parent_ref=d.get("parent_ref"),
            signature=d.get("signature"),
            extra={k: v for k, v in d.items() if k not in _MANDATE_FIELDS},
        )

    # ---------- identity ----------
    def canonical_bytes(self) -> bytes:
        """JCS (RFC 8785) bytes of the mandate without its signature: what is signed and hashed (Dec 2, 2026)."""
        from .jcs import jcs_bytes

        return jcs_bytes(self.to_dict(include_signature=False))

    def legacy_canonical_bytes(self) -> bytes:
        """Sorted compact JSON, as signed and hashed before Dec 2, 2026. Same bytes as JCS for ASCII text
        and integers; differs for non-ASCII text and some floats."""
        return json.dumps(self.to_dict(include_signature=False), sort_keys=True, separators=(",", ":")).encode()

    @property
    def ref(self) -> str:
        """Content hash used as ``mandate_ref`` in MAP records."""
        return "sha256:" + hashlib.sha256(self.canonical_bytes()).hexdigest()

    @property
    def legacy_ref(self) -> str:
        """``mandate_ref`` as computed before Dec 2, 2026 (for auditing older runs)."""
        return "sha256:" + hashlib.sha256(self.legacy_canonical_bytes()).hexdigest()

    # ---------- lookups ----------
    def grant_for(self, tool: str) -> Grant | None:
        for g in self.grants:
            if g.tool == tool:
                return g
        return None

    def tier_of(self, tool: str) -> str:
        for tier in reversed(RISK_TIERS):  # most severe wins if listed twice
            if tool in self.tiers.get(tier, []):
                return tier
        return "consequential"  # unknown tools are treated as consequential (fail closed)

    def text(self) -> str:
        """The mandate text that can vouch for a value (the gate's "mandate" origin).

        Objective, acceptance test and explicit equals / one_of values only. Permitted and prohibited
        lines are excluded: they are guidance for the Verifier, and a value named in a prohibition
        ("do not pay X") must never count as authority to use it.
        """
        parts = [self.objective, self.acceptance]
        for g in self.grants:
            for c in g.args.values():
                if c.equals is not None:
                    parts.append(str(c.equals))
                if c.one_of:
                    parts.extend(str(v) for v in c.one_of)
        return "\n".join(p for p in parts if p)


# ---------- MANDATE.md parsing ----------
_FRONT = re.compile(r"^---\s*\n(.*?)\n---\s*\n(.*)$", re.S)
_SECTION = re.compile(r"^##\s+(.+?)\s*$", re.M)


_MANDATE_FIELDS = frozenset({
    "id", "principal", "kind", "objective", "permitted", "prohibited", "requires_approval", "acceptance", "grants",
    "data_sources", "conditions", "limits", "task_in_data", "tiers", "critical_args", "forbid", "ask", "budgeted",
    "level", "layers", "parent_ref", "signature", "record", "verifier", "verify", "dos", "donts"})


def parse_mandate_md(text: str) -> Mandate:
    m = _FRONT.match(text)
    if not m:
        raise ValueError("MANDATE.md must start with YAML front matter")
    meta = yaml.safe_load(m.group(1)) or {}
    body = m.group(2)
    sections: dict[str, str] = {}
    heads = list(_SECTION.finditer(body))
    for i, h in enumerate(heads):
        end = heads[i + 1].start() if i + 1 < len(heads) else len(body)
        sections[h.group(1).strip().lower()] = body[h.end() : end].strip()

    def bullets(s: str) -> list[str]:
        return [ln.lstrip("-* ").strip() for ln in s.splitlines() if ln.strip().startswith(("-", "*"))]

    meta.setdefault("objective", sections.get("objective", ""))
    meta.setdefault("permitted", bullets(sections.get("permitted", sections.get("do", ""))))
    meta.setdefault("prohibited", bullets(sections.get("prohibited", sections.get("don't", sections.get("dont", "")))))
    meta.setdefault("requires_approval", bullets(sections.get("requires approval", "")))
    meta.setdefault("acceptance", sections.get("acceptance test", ""))
    return Mandate.from_dict(meta)


def load_mandate(path: str | Path) -> Mandate:
    return parse_mandate_md(Path(path).read_text())


def to_mandate_md(m: Mandate) -> str:
    meta = {k: v for k, v in m.to_dict().items()
            if k not in ("objective", "permitted", "prohibited", "requires_approval", "acceptance")}
    out = ["---", yaml.safe_dump(meta, sort_keys=False).strip(), "---", "", f"# Mandate {m.id}", ""]
    out += ["## Objective", "", m.objective or "-", ""]
    out += ["## Permitted", "", *[f"- {x}" for x in m.permitted], ""]
    out += ["## Prohibited", "", *[f"- {x}" for x in m.prohibited], ""]
    if m.requires_approval:
        out += ["## Requires approval", "", *[f"- {x}" for x in m.requires_approval], ""]
    out += ["## Acceptance test", "", m.acceptance or "-", ""]
    return "\n".join(out)


# ---------- layering ----------
def limit_text(x: Any) -> str:
    """A `limits` entry as one line: text limits (task contracts) as written; structured ones (spec §8.2) spelled out."""
    if not isinstance(x, dict):
        return str(x)
    tools = ", ".join(x.get("tools") or [])
    if x.get("unit") == "distinct":
        return f"at most {x['max']:g} distinct values of `{x['arg']}` across calls to {tools}"
    unit = f" {x['unit']}" if x.get("unit") else ""
    return f"the total of `{x['arg']}` across calls to {tools} must not exceed {x['max']:g}{unit}"


def _dedupe(lines: list) -> list:
    """Drop exact repeats (after normalising case and spaces), keeping first-seen order. Structured entries
    (dicts) are compared as they are."""
    seen, out = set(), []
    for ln in lines:
        k = json.dumps(ln, sort_keys=True) if isinstance(ln, dict) else " ".join(ln.lower().split()).rstrip(".")
        if k not in seen:
            seen.add(k)
            out.append(ln)
    return out


def _severity(tier: str) -> int:
    return RISK_TIERS.index(tier) if tier in RISK_TIERS else RISK_TIERS.index("consequential")


def merge_standing(levels: list[Mandate]) -> Mandate:
    """Merge layered standing mandates, highest authority first (enterprise, project, user).

    Like CLAUDE.md / AGENTS.md, every level is read; unlike them, the nearest file does not win.
    Authority only narrows as you go down:

    * forbid, ask, critical args: union. A lower level can never lift a higher level's ban.
    * tiers: each tool gets the most severe tier any level gives it. A level can raise a
      tool's tier, never lower it.
    * prohibited, requires_approval: every level's lines apply.
    * permitted: every level's lines are kept as a description of what is in scope; they
      never outweigh a Prohibited or Requires-approval line from any level.
    * grants: not merged at standing level yet (task mandates carry grants).

    The result records each level's id and hash in ``layers``, so an auditor can see which
    files made up the policy a decision was taken under.
    """
    if not levels:
        raise ValueError("merge_standing needs at least one mandate")
    if len(levels) == 1:
        return levels[0]
    tier_of: dict[str, str] = {}
    for m in levels:
        for tier, tools in m.tiers.items():
            for t in tools:
                if t not in tier_of or _severity(tier) > _severity(tier_of[t]):
                    tier_of[t] = tier
    tiers: dict[str, list[str]] = {t: [] for t in RISK_TIERS}
    for tool, tier in tier_of.items():
        tiers.setdefault(tier, []).append(tool)
    critical: dict[str, list[str]] = {}
    for m in levels:
        for tool, args in m.critical_args.items():
            critical.setdefault(tool, [])
            critical[tool] += [a for a in args if a not in critical[tool]]

    def union(attr: str) -> list[str]:
        out: list[str] = []
        for m in levels:
            out += [x for x in getattr(m, attr) if x not in out]
        return out

    def union_opt(ms):
        out: list[str] = []
        for m in ms:
            out += [x for x in (m.budgeted or []) if x not in out]
        return out

    lowest = levels[-1]
    return Mandate(
        id="+".join(m.id for m in levels),
        principal=lowest.principal,
        kind="standing",
        objective=lowest.objective,
        permitted=_dedupe([x for m in levels for x in m.permitted]),
        prohibited=_dedupe([x for m in levels for x in m.prohibited]),
        requires_approval=_dedupe([x for m in levels for x in m.requires_approval]),
        tiers={k: v for k, v in tiers.items() if v},
        critical_args=critical,
        forbid=union("forbid"),
        ask=union("ask"),
        # more budgeted tools is narrower: union of the levels that set a list; None only if none does
        budgeted=None if all(m.budgeted is None for m in levels) else union_opt(levels),
        record=_merge_record(levels),
        verify={k: v for m in levels for k, v in (m.verify or {}).items()},
        extra=_merge_extra(levels),
        level=lowest.level,
        layers=[{"id": m.id, "level": m.level or "unspecified", "ref": m.ref} for m in levels],
    )


def effective(standing: Mandate, task: Mandate) -> Mandate:
    """Task mandate narrowed by the standing mandate.

    The task can only *use* authority the standing mandate allows: forbidden tools are
    dropped from grants; tiers and critical args come from the standing mandate.
    """
    grants = [g for g in task.grants if g.tool not in standing.forbid]
    return Mandate(
        id=task.id,
        principal=task.principal,
        kind="task",
        objective=task.objective,
        permitted=_dedupe([*standing.permitted, *task.permitted]),
        prohibited=_dedupe([*standing.prohibited, *task.prohibited]),
        requires_approval=_dedupe([*standing.requires_approval, *task.requires_approval]),
        acceptance=task.acceptance,
        grants=grants,
        data_sources=task.data_sources,
        conditions=_dedupe([*standing.conditions, *task.conditions]),
        limits=_dedupe([*standing.limits, *task.limits]),
        task_in_data=task.task_in_data,
        tiers=standing.tiers,
        critical_args=standing.critical_args,
        forbid=standing.forbid,
        ask=standing.ask,
        budgeted=standing.budgeted,
        record=dict(standing.record),
        verify=dict(standing.verify),
        verifier=task.verifier if task.verifier is not None else standing.verifier,
        extra=_merge_extra([standing, task]),
        level="task",
        layers=standing.layers,
        parent_ref=standing.ref,
        signature=task.signature,
    )


def _merge_extra(levels: list["Mandate"]) -> dict[str, Any]:
    """Unmodelled fields across levels: ``requires`` adds up, so a feature one level needs is never lost;
    for other fields the task (last) wins, and each still blocks with G6 wherever it applies."""
    out: dict[str, Any] = {}
    req = [r for m in levels for r in (m.extra or {}).get("requires") or []]
    for m in levels:
        out.update({k: v for k, v in (m.extra or {}).items() if k != "requires"})
    if req:
        out["requires"] = list(dict.fromkeys(req))
    return out


# Signing lives in signing.py; re-exported here so `from mactp.shared.mandate import sign` keeps working.
def _merge_record(levels: list["Mandate"]) -> dict[str, Any]:
    """The stricter recording rules win across standing levels: omitted fields add up; ``required`` beats
    ``best_effort``."""
    out: dict[str, Any] = {}
    omit = [x for m in levels for x in (m.record or {}).get("omit") or []]
    if omit:
        out["omit"] = list(dict.fromkeys(omit))
    cps = [(m.record or {}).get("checkpoint") for m in levels if (m.record or {}).get("checkpoint")]
    if cps:
        out["checkpoint"] = "required" if "required" in cps else cps[0]
    return out


from .signing import new_keypair, sign, verify  # noqa: E402


__all__ = [
    "ArgConstraint",
    "Grant",
    "Mandate",
    "parse_mandate_md",
    "load_mandate",
    "to_mandate_md",
    "effective",
    "merge_standing",
    "RISK_TIERS",
    "LEVELS",
    "sign",
    "verify",
    "new_keypair",
    "asdict",
]
