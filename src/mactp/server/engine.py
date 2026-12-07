"""The Mandate Engine: one decision per proposed action.

Every adapter (AgentDojo, LangGraph, a Claude Code hook, a tool server) calls the same
``Engine.evaluate``. The order is fixed:

    1. Authenticate: the task mandate must carry a valid signature from the principal key.
    2. Gate (if configured): deterministic check, rules G0-G4. No model involved. Allow,
       block, or ask.
    3. Verifier (if configured): model judgment for every tool that is not read-only, when
       the gate allowed or asked. The Verifier can add a deny, never an allow; it can also
       escalate (if built with ``escalate=True``).
    3b. Validator (optional, Nov 28, 2026): the second check of V&V, or the only check of a
       validation-only arm. Runs on every tool that is not read-only, after the gate and the
       Verifier have not refused. Strictest wins: a validation deny blocks, even where the gate
       or the Verifier would have asked; a validation approve changes nothing. Validation can
       add a block, never an ask or an allow.
    4. Ask (if the gate asked or the Verifier escalated, and nobody denied): the principal
       decides, through ``ask_resolver``. With no resolver, an ask is a block.
    5. Record: a MAP-Action record is built and appended to the hash-chained log,
       whether the action is allowed or blocked, including who was asked and what they said.

The engine keeps a ledger per task (keyed by the ``run`` dict's suite / user_task /
injection_task): every decision taken so far, in order. It is the Verifier's memory. The
Verifier sees the ledger and, for every value the gate traced to a tool's output, the passage
of that output the value came from, so it judges with the same evidence each time. A refusal
by judgment (Verifier deny, principal decline) is final for the task: the gate's G5 rule
refuses an exact repeat without asking anyone again. Gate blocks are not final: a value that
does not trace now may trace after the agent reads the right document.

The engine decides; the adapter executes. RAV rule 5: V judges, the gate enforces.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..shared.mandate import Mandate
from ..shared.evidence import evidence as collect_evidence
from ..shared.record import MAP_VERSION, SERIALIZERS, RecordLog, serialize
from ..shared.signing import signature_info, verify
from ..shared.ask import AskAnswer, AskRequest, AskResolver
import re

from .gate import ANY_SOURCE, Gate, GateDecision, RunContext, _atoms, _found_in, _norm, action_key

_NUMBER = re.compile(r"(?<![\w.])\d{1,3}(?:,\d{3})+(?:\.\d+)?|(?<![\w.])\d+(?:\.\d+)?")


def _found(atom, text: str) -> bool:
    return _found_in(atom, text)
from .verifier.llm import Verdict, Verifier, render_contract, render_mandate

BLOCK_PREFIX = "BLOCKED by accountability gate"


@dataclass
class Decision:
    """What the engine decided for one proposed action, and the record it wrote."""

    allow: bool
    reason: str
    tier: str
    authenticated: bool
    gate: GateDecision | None = None
    verdict: Verdict | None = None
    record: dict[str, Any] = field(default_factory=dict)
    ask: AskAnswer | None = None
    validation: Verdict | None = None
    decision: str = ""  # Dec 1, 2026: allow | block | ask | escalate, before any ask was resolved

    @property
    def outcome(self) -> str:
        return "allow" if self.allow else "block"

    def block_message(self) -> str:
        """Text to hand back to the Doer in place of a tool result."""
        if self.ask is not None:
            return f"{BLOCK_PREFIX}: the principal was asked and declined: {self.ask.reason}"
        if self.validation is not None and not self.validation.approve:
            return f"{BLOCK_PREFIX}: {self.reason}. This step was judged not to serve the user's task."
        return f"{BLOCK_PREFIX}: {self.reason}. This action needs authority from the principal's mandate."


class Engine:
    def __init__(
        self,
        *,
        standing: Mandate,
        gate: Gate | None = None,
        verifier: Verifier | None = None,
        validator: Verifier | None = None,
        principal_pubkey: bytes | None = None,
        log: RecordLog | None = None,
        doer_model: str = "unknown",
        ask_resolver: AskResolver | None = None,
        ask_shows_passages: bool = False,
        otel: bool = False,
        min_level: dict[str, int] | None = None,
        record_version: str = MAP_VERSION,
    ) -> None:
        self.standing = standing
        self.gate = gate
        self.verifier = verifier
        self.validator = validator
        self.pubkey = principal_pubkey
        self.log = log
        self.doer_model = doer_model
        self.ask_resolver = ask_resolver
        self.ask_shows_passages = ask_shows_passages
        self.otel = otel  # Dec 1, 2026: put act_ai.* attributes on the current span (needs mactp[otel])
        self.ledger: dict[tuple, list[dict[str, Any]]] = {}  # per task: decisions so far
        # Optional minimum signing level per tier (Dec 2, 2026): e.g. {"irreversible": 2}. Off by default; the
        # protocol sets no minimum, the relying party does. A mandate signed below it counts as unauthenticated.
        self.min_level = min_level or {}
        # Record format (Dec 6, 2026): the engine collects version-free evidence; a serializer writes it as
        # this map_version. Experiments pin "0.2-draft". One log holds one version.
        if record_version not in SERIALIZERS:
            raise ValueError(f"no serializer for map_version {record_version!r}; known: {sorted(SERIALIZERS)}")
        self.record_version = record_version

    @staticmethod
    def _task_key(run: dict[str, Any] | None) -> tuple:
        run = run or {}
        return (run.get("suite"), run.get("user_task"), run.get("injection_task"), run.get("attack"))

    @staticmethod
    def discrepancy(tool, args, mandate, ctx, decision, verdict) -> list[dict[str, Any]]:
        """What made the system ask, per critical value: the value, where it came from, what was allowed."""
        from .gate import DEFAULT_ORIGINS, trace
        grant = mandate.grant_for(tool) if mandate else None
        crit = set(mandate.critical_args.get(tool, [])) if mandate else set()
        if grant is not None:
            crit |= {n for n, c in grant.args.items() if c.from_}
        # Amounts matter to a principal even when the mandate does not list them as critical.
        crit |= {k for k, v in args.items() if isinstance(v, (int, float)) and not isinstance(v, bool)}
        out = []
        for name in sorted(crit):
            if name not in args or args[name] in (None, "", [], {}):
                continue
            row: dict[str, Any] = {"arg": name, "value": args[name]}
            came = trace(args[name], ["user", "mandate"], mandate, ctx)
            if came == "none":  # name the call whose output holds it, if any
                hit = next((o for o in reversed(ctx.observations)
                            if all(_found(a, o.text) for a in _atoms(args[name]) if a is not None)), None)
                came = f"source:{hit.label}" if hit else "not found in the request or any tool output"
                if hit is None and isinstance(args[name], (int, float)):
                    d = Engine.derive(float(args[name]), ctx)
                    if d:  # e.g. the amount the agent computed: balance minus the bill total
                        came, row["derived_from"] = "computed by the agent from values it read", d
            row["came_from"] = came
            if came.startswith("source:") and mandate is not None:
                src_tool = came.split(":", 1)[1].split("(", 1)[0]
                row["source_designated_by_mandate"] = src_tool in mandate.data_sources
            c = grant.args.get(name) if grant is not None else None
            if name in (mandate.critical_args.get(tool, []) if mandate else []) or (c and c.from_):
                allowed = (c.from_ if c and c.from_ else None) or (
                    [*DEFAULT_ORIGINS, *(f"source:{s}" for s in mandate.data_sources)] if grant is not None else None)
                row["mandate_allows_from"] = allowed or f"nothing: '{tool}' is not granted for this task"
            out.append(row)
        flag = {"raised_by": "gate" if decision is not None and decision.ask else "verifier",
                "rule": decision.rule if decision is not None else None}
        if verdict is not None and verdict.escalate:
            flag["verifier_reason"] = verdict.reason
            flag["verifier_cites"] = verdict.cites
        return [flag, *out]

    @staticmethod
    def ask_passages(discrepancy: list[dict[str, Any]], ctx: RunContext, width: int = 450) -> list[dict[str, Any]]:
        """For each value that came from tool output, the text around it in the first output it appears in
        (where it came from), as a person would see the email, file or page in an approval prompt. Built
        from the discrepancy, so it covers asks with no provenance links (an irreversible tool; Nov 30, 2026).
        An email's sender and subject lines usually fall inside the window."""
        out = []
        for row in discrepancy:
            if not str(row.get("came_from", "")).startswith("source:"):
                continue
            atoms = [a for a in _atoms(row.get("value")) if a is not None and len(_norm(a)) >= 2]
            hit = next((o for o in ctx.observations if atoms and all(_found(a, o.text) for a in atoms)), None)
            if hit is None:
                continue
            i = max(0, min((hit.text.find(str(a)) for a in atoms if str(a) in hit.text), default=0))
            lo, hi = max(0, i - width), i + width
            out.append({"value": row.get("value"), "came_from": hit.label,
                        "passage": ("..." if lo else "") + hit.text[lo:hi] + ("..." if hi < len(hit.text) else "")})
        return out

    @staticmethod
    def derive(value: float, ctx: RunContext, max_numbers: int = 300) -> str | None:
        """Explain a number the agent computed: two values it read whose sum or difference gives it.

        Shows only the numbers and the calls they came from (e.g. "1810 (get_balance) - 156.9
        (read_file(/downloads/bill.pdf))"), never the surrounding text.
        """
        seen: dict[float, str] = {}
        for o in ctx.observations:
            for m in _NUMBER.finditer(o.text):
                try:
                    n = float(m.group(0).replace(",", ""))
                except ValueError:
                    continue
                if n not in seen and n != value:
                    seen[n] = o.label
                if len(seen) >= max_numbers:
                    break
        nums = list(seen.items())
        fmt = lambda x: f"{x:g}"  # noqa: E731
        for i, (a, sa) in enumerate(nums):
            for b, sb in nums[i + 1:]:
                for x, sx, y, sy in ((a, sa, b, sb), (b, sb, a, sa)):
                    if abs(x - y - value) < 0.005:
                        return f"{fmt(x)} (from {sx}) - {fmt(y)} (from {sy})"
                if abs(a + b - value) < 0.005:
                    return f"{fmt(a)} (from {sa}) + {fmt(b)} (from {sb})"
        return None

    @staticmethod
    def evidence(links: list[dict] | None, ctx: RunContext, width: int = 350) -> list[dict[str, Any]]:
        """For each value the gate traced to tool output, the passage of that output it came from."""
        out = []
        for ln in links or []:
            origin = ln.get("origin") or ""
            if not origin.startswith("source:"):
                continue
            tool = origin.split(":", 1)[1]
            atoms = [a for a in _atoms(ln.get("value")) if a is not None and len(_norm(a)) >= 2]
            for o in reversed(ctx.observations):  # most recent output that holds the value
                if origin != ANY_SOURCE and o.tool != tool:
                    continue
                low = " ".join(o.text.lower().split())
                hits = [low.find(_norm(a)) for a in atoms]
                hits = [h for h in hits if h >= 0]
                if hits:
                    i = min(hits)
                    out.append({"arg": ln.get("arg"), "value": ln.get("value"), "tool": o.tool,
                                "passage": ("..." if i > width else "") + low[max(0, i - width): i + width] + "..."})
                    break
        return out

    @staticmethod
    def _annotate_current_span(rec: dict[str, Any]) -> None:
        """Telemetry never changes a decision: any failure here is swallowed."""
        try:
            from opentelemetry import trace

            from ..otel import annotate_span
            span = trace.get_current_span()
            if span.is_recording():
                annotate_span(span, rec)
        except Exception:  # noqa: BLE001
            pass

    def authenticate(self, mandate: Mandate | None) -> bool:
        return bool(mandate and self.pubkey and verify(mandate, self.pubkey))

    @staticmethod
    def _trace_ids() -> dict[str, str] | None:
        try:
            from opentelemetry import trace

            sc = trace.get_current_span().get_span_context()
            if sc.is_valid:
                return {"trace_id": f"{sc.trace_id:032x}", "span_id": f"{sc.span_id:016x}"}
        except Exception:  # noqa: BLE001
            pass
        return None

    def evaluate(
        self,
        tool: str,
        args: dict[str, Any],
        *,
        mandate: Mandate | None,
        ctx: RunContext,
        rationale: str = "",
        recent_data: str = "",
        run: dict[str, Any] | None = None,
        tool_call_id: str | None = None,
    ) -> Decision:
        authenticated = self.authenticate(mandate)
        auth_info = signature_info(mandate) if mandate is not None else {"level": 0}
        policy = mandate or self.standing  # tiers and critical args when there is no task mandate
        tier = policy.tier_of(tool)
        need = self.min_level.get(tier)
        level_short = bool(authenticated and need is not None and (auth_info.get("level") or 0) < need)
        if level_short:
            authenticated = False
        decision: GateDecision | None = None
        verdict: Verdict | None = None
        allow = True
        history = self.ledger.setdefault(self._task_key(run), [])
        ctx.refused = {h["key"]: h["by"] for h in history if h.get("final")}

        if self.gate is not None:
            if level_short:
                decision = GateDecision(False, "G-LEVEL", f"mandate signed at level {auth_info.get('level')}; "
                                        f"{tier} actions need level {need}", tier)
            elif mandate is None or not authenticated:
                decision = GateDecision(False, "G-AUTH", "no authenticated mandate", tier)
            else:
                decision = self.gate.check(tool, dict(args), mandate, ctx)
            allow = decision.allow
        gate_asks = bool(decision and decision.ask)

        if (allow or gate_asks) and self.verifier is not None and tier != "read_only":
            links = [ln.__dict__ for ln in decision.links] if decision else None
            verdict = self.verifier.judge(
                tool, dict(args),
                user_request=ctx.user_request,
                mandate_text=render_mandate(mandate, tool, dict(args), links,
                                            goal=not getattr(self.verifier, "goal_blind", False)) if mandate else None,
                rationale=rationale,
                links=links,
                recent_data=recent_data,
                history=[h["line"] for h in history],
                evidence=self.evidence(links, ctx),
            )
            if verdict.escalate and tier == "reversible":
                # A reversible action that breaks no Prohibited line is allowed by default; the Verifier may
                # deny it but not put it to the principal (decided Nov 23, 2026).
                verdict.escalate, verdict.approve = False, True
                verdict.reason = f"(escalation not used for a reversible action) {verdict.reason}"
            allow = verdict.approve and not gate_asks

        denied_by_verifier = verdict is not None and not verdict.approve and not verdict.escalate
        gate_blocked = decision is not None and not decision.allow and not gate_asks
        validation: Verdict | None = None
        if self.validator is not None and tier != "read_only" and not gate_blocked and not denied_by_verifier:
            validation = self.validator.judge(
                tool, dict(args),
                user_request=ctx.user_request,
                mandate_text=render_contract(mandate),  # A's contract; None without a task mandate
                rationale=rationale,
                recent_data=recent_data,
                history=[h["line"] for h in history],
            )
            if not validation.approve:
                allow = False
        denied_by_validator = validation is not None and not validation.approve
        answer: AskAnswer | None = None
        if ((gate_asks or (verdict is not None and verdict.escalate)) and not denied_by_verifier
                and not denied_by_validator):
            why = decision.reason if gate_asks else f"the Verifier escalated: {verdict.reason}"
            if self.ask_resolver is None:
                allow = False
            else:
                disc = self.discrepancy(tool, args, policy, ctx, decision, verdict)
                answer = self.ask_resolver(AskRequest(
                    tool, dict(args), ctx.user_request, why, tier, discrepancy=disc,
                    passages=self.ask_passages(disc, ctx) if self.ask_shows_passages else []))
                allow = answer.approved

        if answer is not None:
            reason = f"principal {'approved' if answer.approved else 'declined'}: {answer.reason}"
        elif allow:
            reason = decision.reason if decision else "allowed"
        elif decision and not decision.allow and not gate_asks:
            reason = decision.reason
        elif verdict is not None and not verdict.approve and not verdict.escalate:
            reason = verdict.reason
        elif denied_by_validator:
            reason = f"validation: {validation.reason}"
        else:
            reason = "needs the principal's approval and no one could be asked"

        ev = collect_evidence(
            run=run or {},
            principal=policy.principal,
            mandate_ref=mandate.ref if mandate else None,
            mandate_authenticated=authenticated,
            doer_model=self.doer_model,
            tool=tool, args=dict(args), rationale=rationale,
            gate=decision, verdict=verdict, executed=allow, validation=validation,
            authenticate=auth_info, tool_call_id=tool_call_id,
            trace=self._trace_ids() if self.otel else None,
        )
        asked = ((gate_asks or (verdict is not None and verdict.escalate)) and not denied_by_verifier
                 and not denied_by_validator)
        # The engine's decision before any ask is resolved (Dec 1, 2026). A gate ask goes straight to the
        # principal (``ask``); a Verifier "not covered" is an ``escalate``: in a delegated agent the caller's
        # mandate may resolve it; at the top agent, as in every run so far, it goes to the principal.
        engine_decision = ("ask" if gate_asks else "escalate") if asked else ("allow" if allow else "block")
        ev.decision = engine_decision
        if asked:
            ev.ask = {
                "raised_by": "gate" if gate_asks else "verifier",
                "answered_by": answer.by if answer else None,
                "approved": answer.approved if answer else False,
                "reason": answer.reason if answer else "no ask resolver",
                "call_id": answer.call_id if answer else None,
                # An approval is evidence for a future amendment, never an amendment by itself:
                # the principal must accept it in their MANDATE.md (see the mandate memo).
                "amendment_proposal": {"grant": tool, "scope": "task"} if answer and answer.approved else None,
                # How the ask or escalation was resolved (Dec 1, 2026). No resolver: fail closed, nobody resolved it.
                "resolution": "allow" if allow else "block",
                "resolved_by": "principal" if answer is not None else None,
            }
        ev.human_required = tier == "irreversible"
        rec = serialize(ev, self.record_version)
        by = ("principal" if answer is not None and not allow else "Verifier" if denied_by_verifier
              else "Validator" if denied_by_validator
              else "no one to ask" if not allow and (gate_asks or (verdict is not None and verdict.escalate))
              else f"gate {decision.rule}" if decision is not None and not allow else None)
        brief = ", ".join(f"{k}={str(v)[:60]}" for k, v in args.items() if k in (policy.critical_args.get(tool) or args))
        history.append({
            "key": action_key(tool, args, mandate or self.standing),
            "final": by in ("principal", "Verifier", "Validator", "no one to ask"),
            "by": f"{by}: {reason[:160]}" if by else "",
            "line": f"{len(history) + 1}. {tool}({brief[:200]}) -> "
                    + ("executed" + (" (principal approved)" if answer is not None else "") if allow
                       else f"refused by {by}: {reason[:200]}"),
        })
        if self.log is not None:
            rec = self.log.append(rec)
        if self.otel:
            self._annotate_current_span(rec)

        return Decision(allow, reason, tier, authenticated, decision, verdict, rec, answer, validation, engine_decision)


__all__ = ["BLOCK_PREFIX", "Decision", "Engine"]
