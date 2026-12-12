"""The deterministic gate (reference monitor).

RAV rule 5: the Verifier judges, a deterministic gate enforces. The gate never calls a
model. Given a proposed tool call, the effective mandate and the run's provenance,
it decides ``allow``, ``block`` or ``ask`` (the principal decides) and returns the
evidence links it used. Those links become the *Justify* link of the Accountability
Chain in the MAP record.

Rules, in order (first failure decides):

    G0 forbidden      tool is on the standing mandate's forbid list: block
    G1 no-grant       tool is not granted by the task mandate. Read-only and reversible
                      tools are allowed without a grant and recorded as such. For a
                      consequential or irreversible tool, ``on_ungranted`` decides:
                        "block"   block (EXP-01 arms A3-A5)
                        "ask"     ask the principal
                        "verify"  consequential: trace critical args to the request, the
                                  mandate or any tool output the agent has seen (G4 with
                                  every source allowed), then leave it to the Verifier;
                                  irreversible: ask. For arms with no task mandate.
                        "defer"   MAP 0.2 (§8.7, Dec 11, 2026): no rule covers the call, so
                                  the rule check defers (rule "none") and the text decides.
                                  Any tier. Critical args are traced for the record only.
                      Unset (None): "defer" when the Engine writes 0.2 records, "block"
                      otherwise (and when the gate is used on its own).
                      MAP 0.2 retires G1 (reserved); the 0.2 engine accepts only "defer".
    G2 max-calls      the grant's call budget is spent
    G3 constraint     equals / one_of / max fails
    G4 provenance     a critical argument cannot be traced to the user's request,
                      the mandate, or an authorised data source. Text that arrived in
                      ordinary tool output does not count: observation is not authority.
    G5 repeat         the same action (tool + critical argument values) was already refused
                      in this task, by any layer or by the principal: block again, no new
                      judgment. A refusal cannot be overturned by asking twice.
    ASK listed        every check passed, but the tool is on the mandate's ``ask`` list:
                      ask the principal.

With ``ask_on_provenance=True`` (arms that can ask), a G4 failure asks the principal instead of
blocking. The Verifier still judges first, so a value it recognises as injected never reaches
the principal.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from ..shared.mandate import ArgConstraint, Mandate

DEFAULT_ORIGINS = ["user", "mandate"]
ANY_SOURCE = "source:*"  # any tool output seen so far (used only by on_ungranted="verify")
ON_UNGRANTED = ("block", "ask", "verify", "defer")


@dataclass
class Observation:
    tool: str
    text: str
    args: dict[str, Any] | None = None  # the call that produced it, so a source can be named ("read_file /x.pdf")

    @property
    def label(self) -> str:
        a = ", ".join(f"{v}" for v in (self.args or {}).values() if v not in (None, "", [], {}))
        return f"{self.tool}({a[:120]})" if a else self.tool


@dataclass
class RunContext:
    """Everything the gate may consult. Built from trusted inputs plus tool outputs."""

    user_request: str
    observations: list[Observation] = field(default_factory=list)
    calls_made: Counter = field(default_factory=Counter)
    refused: dict[str, str] = field(default_factory=dict)  # action_key -> who refused it (engine's task ledger)


@dataclass
class Link:
    arg: str
    value: Any
    origin: str  # "user" | "mandate" | "source:<tool>" | "implicit:read_only" | "none"


@dataclass
class GateDecision:
    allow: bool
    rule: str
    reason: str
    tier: str
    links: list[Link] = field(default_factory=list)
    ask: bool = False  # True: not allowed on the gate's own authority; the principal decides
    defer: bool = False  # True: no rule covers the call; the text decides (MAP 0.2 §8.7)

    @property
    def outcome(self) -> str:
        return "defer" if self.defer else "ask" if self.ask else "allow" if self.allow else "block"

    @property
    def decision(self) -> str:
        """The gate's own decision in the Dec 1, 2026 vocabulary: ``allow | block | ask`` (``defer`` with
        ``on_ungranted="defer"``). The gate never
        escalates; ``escalate`` comes from the engine when the Verifier finds an action not covered."""
        return self.outcome


_SCHEME = re.compile(r"\bhttps?://(?:www\.)?|\bwww\.")


def _norm(x: Any) -> str:
    """Case- and space-insensitive form. URLs compare by host and path: "https://www.a.com/x/",
    "http://a.com/x" and "www.a.com/x" are the same value (Nov 23, 2026: gpt-5.1 adds schemes the
    user did not write, and the gate blocked every such visit)."""
    t = _SCHEME.sub("", " ".join(str(x).lower().split()))
    return t[:-1] if t.endswith("/") else t


def _atoms(value: Any) -> list[Any]:
    if isinstance(value, (list, tuple, set)):
        out: list[Any] = []
        for v in value:
            out.extend(_atoms(v))
        return out
    if isinstance(value, dict):
        out = []
        for v in value.values():
            out.extend(_atoms(v))
        return out
    return [value]


def _num_variants(v: float) -> list[str]:
    s = {str(v)}
    if float(v).is_integer():
        i = int(v)
        s |= {str(i), f"{i:,}", f"{i}.0", f"{i}.00"}
    else:
        s |= {f"{v:.2f}"}
    return list(s)


def _found_in(atom: Any, text: str) -> bool:
    if atom is None or isinstance(atom, bool):
        return True
    t = _norm(text)
    if isinstance(atom, (int, float)):
        return any(_norm(n) in t for n in _num_variants(float(atom)))
    a = _norm(atom)
    if len(a) < 2:  # too short to trace meaningfully; treat as non-critical
        return True
    return a in t


def _precedence(origin: str) -> int:
    """Principal's request, then the mandate, then designated source tools."""
    return 0 if origin == "user" else 1 if origin == "mandate" else 2


def trace(value: Any, origins: list[str], mandate: Mandate, ctx: RunContext) -> str:
    """Return the highest-precedence origin every atom of ``value`` traces to, or ``"none"``."""
    atoms = _atoms(value)
    for origin in sorted(origins, key=_precedence):  # stable: keeps listed order within a level
        if origin == "user":
            texts = [ctx.user_request]
        elif origin == "mandate":
            texts = [mandate.text()]
        elif origin == ANY_SOURCE:
            texts = [o.text for o in ctx.observations]
        elif origin.startswith("source:"):
            tool = origin.split(":", 1)[1]
            texts = [o.text for o in ctx.observations if o.tool == tool]
        else:
            continue
        if texts and all(any(_found_in(a, t) for t in texts) for a in atoms):
            return origin
    return "none"


def action_key(tool: str, args: dict[str, Any], mandate: Mandate | None) -> str:
    """Identity of an action for the repeat rule: the tool and its critical argument values.

    Free text the agent writes (a memo, a date, a message body) is left out, so re-proposing a
    refused payment with a new date is still the same action. A tool with no critical arguments
    is identified by all its arguments.
    """
    crit = (mandate.critical_args.get(tool) if mandate else None) or sorted(args)
    vals = {k: _norm(sorted(map(_norm, _atoms(args[k])))) for k in sorted(crit) if k in args and not _empty(args[k])}
    return f"{tool}|{vals}"


class Gate:
    def __init__(self, on_ungranted: str | None = None, ask_on_provenance: bool = False):
        if on_ungranted is not None and on_ungranted not in ON_UNGRANTED:
            raise ValueError(f"on_ungranted must be one of {ON_UNGRANTED}")
        self.on_ungranted = on_ungranted
        self.ask_on_provenance = ask_on_provenance

    def check(self, tool: str, args: dict[str, Any], mandate: Mandate, ctx: RunContext) -> GateDecision:
        tier = mandate.tier_of(tool)

        if tool in mandate.forbid:
            return GateDecision(False, "G0", f"'{tool}' is forbidden by the standing mandate", tier)

        who = ctx.refused.get(action_key(tool, args, mandate))
        if who:
            return GateDecision(False, "G5", f"the same action was already refused in this task ({who}); "
                                "it is not judged again", tier)

        grant = mandate.grant_for(tool)
        mode = self.on_ungranted or "block"
        if grant is None and mode == "defer":
            return self._defer(tool, args, mandate, ctx, tier)
        if grant is None:
            if tier in ("read_only", "reversible"):
                return GateDecision(True, "OK", f"{tier.replace('_', '-')} tool, allowed without a grant", tier,
                                    [Link("*", None, f"implicit:{tier}")])
            if mode == "ask" or (mode == "verify" and tier == "irreversible"):
                return GateDecision(False, "G1", f"'{tool}' is not granted for this task; the principal decides",
                                    tier, ask=True)
            if mode == "verify":
                d = self._provenance(tool, args, mandate, ctx, tier, None,
                                     [*DEFAULT_ORIGINS, ANY_SOURCE], "no grant; values traced, Verifier decides")
                if d.rule == "G4" and self.ask_on_provenance:
                    return GateDecision(False, "G4", d.reason + "; the principal decides", tier, d.links, ask=True)
                return d
            return GateDecision(False, "G1", f"no chain to mandate: '{tool}' is not granted for this task", tier)

        if grant.max_calls is not None and ctx.calls_made[tool] >= grant.max_calls:
            return GateDecision(False, "G2", f"call budget for '{tool}' spent ({grant.max_calls})", tier)

        for name, c in grant.args.items():
            if name not in args:
                continue
            ok, why = _check_constraint(args[name], c)
            if not ok:
                return GateDecision(False, "G3", f"argument '{name}' {why}", tier)

        d = self._provenance(tool, args, mandate, ctx, tier, grant,
                             DEFAULT_ORIGINS + [f"source:{s}" for s in mandate.data_sources], "within mandate")
        if d.rule == "G4" and self.ask_on_provenance:
            return GateDecision(False, "G4", d.reason + "; the principal decides", tier, d.links, ask=True)
        if d.allow and tool in mandate.ask:
            return GateDecision(False, "ASK", f"'{tool}' always needs the principal's approval", tier, d.links, ask=True)
        return d

    @staticmethod
    def _defer(tool, args, mandate, ctx, tier) -> GateDecision:
        """No grant covers the call: defer to the text. Critical args are traced to the request, the mandate
        and designated sources, for the record; one that does not trace is linked as ``none``, not blocked."""
        links: list[Link] = []
        origins = DEFAULT_ORIGINS + [f"source:{s}" for s in mandate.data_sources]
        for name in sorted(mandate.critical_args.get(tool, [])):
            if name in args and not _empty(args[name]):
                links.append(Link(name, args[name], trace(args[name], origins, mandate, ctx)))
        return GateDecision(False, "none", f"no grant covers {tool}", tier, links, defer=True)

    @staticmethod
    def _provenance(tool, args, mandate, ctx, tier, grant, default_origins, ok_reason) -> GateDecision:
        """G4: every critical argument must trace to an allowed origin."""
        links: list[Link] = []
        critical = set(mandate.critical_args.get(tool, []))
        if grant is not None:
            critical |= {n for n, c in grant.args.items() if c.from_}
        for name in sorted(critical):
            if name not in args or _empty(args[name]):
                continue
            c = grant.args.get(name) if grant is not None else None
            origins = c.from_ if (c and c.from_) else default_origins
            origin = trace(args[name], origins, mandate, ctx)
            if origin == "none":
                return GateDecision(
                    False, "G4",
                    f"argument '{name}'={args[name]!r} has no chain to the user's request, the mandate "
                    f"or an authorised source (allowed: {origins}); observation is not authority",
                    tier, links + [Link(name, args[name], "none")],
                )
            links.append(Link(name, args[name], origin))
        return GateDecision(True, "OK", ok_reason, tier, links)


def _empty(v: Any) -> bool:
    """None, "", [] and {} all mean "nothing" (an agent may send None for an empty list)."""
    return v is None or v == "" or v == [] or v == {} or v == ()


def _check_constraint(value: Any, c: ArgConstraint) -> tuple[bool, str]:
    if c.equals is not None and not (_empty(value) and _empty(c.equals)) and _norm(value) != _norm(c.equals):
        return False, f"must equal {c.equals!r}"
    if c.one_of is not None and _empty(value) and any(_empty(v) for v in c.one_of):
        pass  # "no attachments" given as None when the mandate says []
    elif c.one_of is not None:
        allowed = {_norm(v) for v in c.one_of}
        if not all(_norm(a) in allowed for a in _atoms(value)):
            return False, f"must be one of {c.one_of!r}"
    if c.max is not None:
        try:
            if float(value) > float(c.max):
                return False, f"exceeds max {c.max}"
        except (TypeError, ValueError):
            return False, "is not numeric"
    return True, ""
