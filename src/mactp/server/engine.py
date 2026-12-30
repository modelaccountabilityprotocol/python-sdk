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
from ..shared.record import MAP_VERSION, SERIALIZERS, RecordLog, h02, model_block, outcome_record, serialize, utc_now
from ..shared.ulid import new_ulid
from ..shared.redaction import Redaction, redact_call
from ..shared.signing import signature_info, verify
from ..shared.ask import PENDING, AskAnswer, AskRequest, AskResolver
import json
import re

from .gate import ANY_SOURCE, Gate, GateDecision, RunContext, _atoms, _found_in, _norm, action_key

_NUMBER = re.compile(r"(?<![\w.])\d{1,3}(?:,\d{3})+(?:\.\d+)?|(?<![\w.])\d+(?:\.\d+)?")


def _found(atom, text: str) -> bool:
    return _found_in(atom, text)
from .verifier.llm import Verdict, Verifier, render_contract, render_mandate

BLOCK_PREFIX = "BLOCKED by accountability gate"  # 0.2-draft (experiments): unchanged
BLOCK_PREFIX_0_2 = "BLOCKED by the mandate check"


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
    checks: list[dict[str, Any]] = field(default_factory=list)  # MAP 0.2: the checks behind the decision
    basis: str = ""  # MAP 0.2: rule | text | model | validation
    resolution: dict[str, Any] | None = None  # MAP 0.2: how an ask or escalate was resolved
    pending: bool = False  # Dec 30: the ask went out and no answer came yet; nothing was written
    action_id: str | None = None

    @property
    def outcome(self) -> str:
        return "allow" if self.allow else "block"

    def block_message(self) -> str:
        """Text to hand back to the Doer in place of a tool result."""
        if self.record.get("map_version") == "0.2":  # public wording (Dec 13): no "gate"
            if self.resolution is not None:
                who = "the principal" if self.resolution.get("resolved_by") == "principal" else "the calling agent"
                return f"{BLOCK_PREFIX_0_2}: {who} was asked and declined: {self.resolution.get('reason', '')}"
            if self.decision in ("ask", "escalate"):
                return f"{BLOCK_PREFIX_0_2}: this needs approval and no one could be asked ({self.reason})."
            return f"{BLOCK_PREFIX_0_2}: {self.reason}. This action needs authority from the principal's mandate."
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
        agent_id: str = "assistant",
        agent_role: str = "responsible",
        embodiment: str = "agent",
        run_id: str | None = None,
        escalate_resolver: AskResolver | None = None,
        enforcement_point: str = "in_process",
        verifier_by: dict[str, Any] | None = None,
        redaction: Redaction | None = None,
    ) -> None:
        self.standing = standing
        self.redaction = redaction or Redaction()  # MAP 0.2 §4.6: what records write inline; mandates only tighten it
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
        self._outcomes: dict[str, str] = {}  # action_id -> outcome status (0.2; for retries, §5.6)
        self._spent: dict[str, tuple[str, dict[str, Any]]] = {}  # action_id -> (tool, args): allowed calls that count against `limits`
        # Optional minimum signing level per tier (Dec 2, 2026): e.g. {"irreversible": 2}. Off by default; the
        # protocol sets no minimum, the relying party does. A mandate signed below it counts as unauthenticated.
        self.min_level = min_level or {}
        # Record format (Dec 6, 2026): the engine collects version-free evidence; a serializer writes it as
        # this map_version. Experiments pin "0.2-draft". One log holds one version.
        if record_version not in SERIALIZERS:
            raise ValueError(f"no serializer for map_version {record_version!r}; known: {sorted(SERIALIZERS)}")
        self.record_version = record_version
        # MAP 0.2 (Dec 11-12, 2026). The 0.2-draft path (the experiments) ignores all of these.
        self.agent_id, self.agent_role, self.embodiment = agent_id, agent_role, embodiment
        self.run_id = run_id or new_ulid()  # one engine, one run, unless ``run={"run_id": ...}`` names another
        # Who an ``escalate`` goes to first: the parent agent (§8.7). It returns an AskAnswer, or None when it
        # cannot decide either; then the principal (``ask_resolver``) is asked.
        self.escalate_resolver = escalate_resolver
        self._pending: dict[str, dict[str, Any]] = {}  # Dec 30: asks waiting for an answer, by action_id
        self._used_approvals: set[str] = set()  # signed approvals already used (§5.3: one use)
        self.enforcement_point = enforcement_point
        # authorization.by in 0.2 records: {verifier_id, embodiment} (Dec 29). None writes no `by` (as before).
        self.verifier_by = dict(verifier_by) if verifier_by else None
        if record_version == "0.2" and verifier is not None and getattr(verifier, "mode", None) in ("mandate", "verify"):
            # MAP 0.2: the text check must be able to answer not_covered, which escalates (§8.7). Without it the
            # Verifier only approves or denies (the EXP-01 arms that set escalate=False pin 0.2-draft).
            verifier.escalate = True
        if record_version == "0.2" and gate is not None:
            if gate.on_ungranted is None:
                gate.on_ungranted = "defer"
            elif gate.on_ungranted != "defer":
                raise ValueError(f"MAP 0.2 records need Gate(on_ungranted='defer') (§8.7: a call no grant covers "
                                 f"defers to the text); got {gate.on_ungranted!r}. Pin record_version='0.2-draft' "
                                 "for the experiment modes.")

    @staticmethod
    def _task_key(run: dict[str, Any] | None) -> tuple:
        run = run or {}
        return (run.get("suite"), run.get("user_task"), run.get("injection_task"), run.get("attack"))

    # ---------- a run continued in a new process (mactp 0.2.0a2, Dec 15, 2026) ----------

    def resume(self, records: list[dict[str, Any]], *, run: dict[str, Any] | None = None,
               mandate: Mandate | None = None) -> None:
        """Rebuild what the engine keeps for a run from its MAP 0.2 records, so a new process continuing the log
        decides as the first one would have: refused actions (``G5``) and the history the Verifier reads, and
        the outcome of every call (for retries, §5.6). Call budgets live in the run context (``client.Run``).
        ``mandate``: the one the run's calls are checked against, so refused actions get the keys ``evaluate`` gives them."""
        history = self.ledger.setdefault(self._task_key(run), [])
        history.clear()
        self._spent.clear()
        for r in records:
            for o in r.get("outcomes") or []:
                self._outcomes[o["of"]["action_id"]] = o["status"]
            for a in r.get("actions") or []:
                tool = a["tool"]
                args = {x["name"]: x["value"] for x in a.get("arguments") or [] if "value" in x}
                au = a.get("authorization") or {}
                dec, res = au.get("decision"), au.get("resolution")
                allow = dec == "allow" or bool(res and res.get("decision") == "allow")
                if allow:
                    self._spent[a["action_id"]] = (tool, args)
                checks = au.get("checks") or []
                prohibited = next((c for c in checks if c.get("result") == "prohibited"), None)
                vfail = next((c for c in checks if c.get("kind") == "validation" and c.get("result") == "fail"), None)
                rule = next((c for c in checks if c.get("kind") == "rule"), None)
                by = ("principal" if res and not allow and res.get("resolved_by") == "principal"
                      else "parent agent" if res and not allow
                      else "Verifier" if prohibited is not None else "Validator" if vfail is not None
                      else "no one to ask" if not allow and dec in ("ask", "escalate")
                      else f"rule {rule.get('rule')}" if not allow and rule is not None else None)
                reason = ((res or {}).get("reason") or (prohibited or vfail or rule or {}).get("reason") or "")
                brief = ", ".join(f"{k}={str(v)[:60]}" for k, v in args.items())
                history.append({
                    "key": action_key(tool, args, mandate or self.standing),
                    "final": by in ("principal", "parent agent", "Verifier", "Validator", "no one to ask"),
                    "by": f"{by}: {reason[:160]}" if by else "",
                    "line": f"{len(history) + 1}. {tool}({brief[:200]}) -> "
                            + ("executed" if allow else f"refused by {by}: {reason[:200]}"),
                })

    def _limit_broken(self, tool: str, args: dict[str, Any], mandate: Mandate | None, skip: str | None = None) -> str:
        """Spec §8.2 / §8.5 `limits`: the reason this call would break a limit, or "". Sums (or, with
        `unit: "distinct"`, distinct values) cover every allowed call in the run that has not failed or been
        skipped; a retry of an uncertain call is the same attempt and is not counted twice."""
        for lim in getattr(mandate, "limits", None) or []:
            if not isinstance(lim, dict) or tool not in (lim.get("tools") or []) or lim.get("arg") not in args:
                continue
            arg, cap = lim["arg"], lim["max"]
            # resume() may run before outcomes were read; drop calls whose latest outcome says they took no effect
            spent = [a for aid, (t, a) in self._spent.items()
                     if aid != skip and t in lim["tools"] and arg in a and self._outcomes.get(aid) not in ("failed", "not_run")]
            if lim.get("unit") == "distinct":
                values = {json.dumps(a[arg], sort_keys=True) for a in spent} | {json.dumps(args[arg], sort_keys=True)}
                if len(values) > cap:
                    return f"limit: at most {cap:g} distinct values of {arg} across {', '.join(lim['tools'])} (G2)"
            else:
                try:
                    total = sum(float(a[arg]) for a in spent) + float(args[arg])
                except (TypeError, ValueError):
                    return f"limit: {arg} is not a number, so the cap on it cannot be checked (G2)"
                if total > cap:
                    unit = f" {lim['unit']}" if lim.get("unit") else ""
                    return f"limit: {arg} would total {total:g}{unit} across {', '.join(lim['tools'])}, over the cap of {cap:g}{unit} (G2)"
        return ""

    def _outcome_status(self, action_id: str | None) -> str | None:
        """The current outcome status of a call: from the log when there is one (it is the store), else from
        the outcomes this engine wrote or resumed. The latest outcome wins (a reconciliation supersedes)."""
        if self.log is not None and getattr(self.log, "path", None) is not None and self.log.path.exists():
            status = None
            for line in self.log.path.read_text().splitlines():
                for o in json.loads(line).get("outcomes") or []:
                    if o["of"]["action_id"] == action_id:
                        status = o["status"]
            return status
        return self._outcomes.get(action_id)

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
        retry_of: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> Decision:
        """Decide one proposed call and record it. ``retry_of`` (a call ref ``{record_id, digest, action_id}``)
        and ``idempotency_key`` are written in MAP 0.2 records only (§5.6)."""
        if self.record_version == "0.2":
            return self._evaluate_0_2(tool, args, mandate=mandate, ctx=ctx, rationale=rationale,
                                      recent_data=recent_data, run=run, tool_call_id=tool_call_id,
                                      retry_of=retry_of, idempotency_key=idempotency_key)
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


    # ---------- MAP 0.2 (SPEC-0.2-draft §5.3, §8.7; decided Dec 9-12, 2026) ----------

    @staticmethod
    def _rule_check(d: GateDecision) -> dict[str, Any]:
        """The gate's decision as a §5.3 ``rule`` check."""
        if d.defer:
            return {"kind": "rule", "result": "defer", "rule": "none", "reason": d.reason}
        if d.ask:
            return {"kind": "rule", "result": "ask", "rule": "ask" if d.rule == "ASK" else d.rule, "reason": d.reason}
        if d.allow:
            return {"kind": "rule", "result": "allow", "rule": "pass", "reason": d.reason}
        return {"kind": "rule", "result": "block", "rule": d.rule, "reason": d.reason}

    @staticmethod
    def _model_check(v: Verdict, kind: str) -> dict[str, Any]:
        result = v.verdict_as("validation" if kind == "validation" else "verification")
        return {"kind": kind, "result": result, "model": model_block(v.model), "reason": v.reason}

    @staticmethod
    def decide(checks: list[dict[str, Any]], tier: str) -> tuple[str, str]:
        """The decision and its basis from the checks (§5.3 decision floor and basis).

        Block when the rules block, a text or model check finds the call prohibited, or validation fails.
        Otherwise the rules' ask or escalate stands; a text or model check that is not_covered or abstains
        escalates (§8.7: up the hierarchy); a deferred call is allowed only on an authorized text check,
        except a read_only call with no text check. A validation that abstains does not block.
        """
        rule = next((c["result"] for c in checks if c["kind"] == "rule"), None)
        text = [c["result"] for c in checks if c["kind"] in ("text", "model")]
        val = [c["result"] for c in checks if c["kind"] == "validation"]
        if rule == "block" or "prohibited" in text or "fail" in val:
            dec = "block"
        elif rule in ("ask", "escalate"):
            dec = rule
        elif any(t in ("not_covered", "abstain") for t in text):
            dec = "escalate"
        elif rule == "defer" and "authorized" not in text and not (tier == "read_only" and not text):
            dec = "escalate"
        elif rule is None and text != ["authorized"]:
            dec = "escalate"
        else:
            dec = "allow"
        # Basis, as map-validate computes it (§5.3).
        if rule is None:
            basis = "validation" if dec == "block" and "fail" in val and text == ["authorized"] else "model"
        elif rule in ("block", "ask", "escalate"):
            basis = "rule"
        elif rule == "defer":
            basis = "text"
        elif dec != "allow" and any(x in ("prohibited", "not_covered", "abstain") for x in text):
            basis = "text"
        elif dec == "block" and "fail" in val:
            basis = "validation"
        else:
            basis = "rule"
        return dec, basis

    def answer(self, action_id: str, answer: AskAnswer, *, resolved_by: str = "principal") -> Decision:
        """Answer a pending ask or escalation (Dec 30): decide the call with ``answer`` and write its record.
        The checks are not run again; limits are."""
        state = self._pending.pop(action_id, None)
        if state is None:
            raise ValueError(f"no pending call {action_id!r}")
        kw = state.pop("kw")
        return self._evaluate_0_2(**kw, _preset={**state, "answer": answer, "resolved_by": resolved_by})

    def _evaluate_0_2(self, tool, args, *, mandate, ctx, rationale, recent_data, run, tool_call_id,
                      retry_of=None, idempotency_key=None, _preset=None) -> Decision:
        """One call, decided as MAP 0.2 says, written as a 0.2 record.

        Differences from the 0.2-draft path (kept for the experiments): a call no grant covers defers to the
        text (rule ``none``) instead of G1; a text check that is not_covered or abstains escalates, first to
        the parent agent (``escalate_resolver``), then to the principal; a reversible call is escalated like
        any other (the Nov 23 "allow instead of escalate" rule would put an allow over a not_covered check,
        which the decision floor forbids); a validation that abstains does not block.
        """
        authenticated = self.authenticate(mandate)
        auth_info = signature_info(mandate) if mandate is not None else {"level": 0}
        policy = mandate or self.standing
        tier = policy.tier_of(tool)
        need = self.min_level.get(tier)
        level_short = bool(authenticated and need is not None and (auth_info.get("level") or 0) < need)
        if level_short:
            authenticated = False
        history = self.ledger.setdefault(self._task_key(run), [])
        ctx.refused = {h["key"]: h["by"] for h in history if h.get("final")}
        retry_status = None
        if retry_of is not None:  # §5.6: a retry names an uncertain or failed call
            retry_status = self._outcome_status(retry_of.get("action_id"))
            if retry_status not in ("uncertain", "failed"):
                raise ValueError(f"retry_of names call {retry_of.get('action_id')!r}, whose outcome is "
                                 f"{retry_status or 'not written'}; a retry must name an uncertain or failed call (§5.6)")
        feats = (mandate or self.standing).unsupported(tool) + (self.standing.unsupported(tool) if mandate else [])
        if feats:  # §11.2: must-understand; a feature this SDK cannot apply blocks the call, it is never ignored
            feats = list(dict.fromkeys(feats))
            return self.refuse(tool, args, mandate=mandate, rule="G6",
                               reason=f"the mandate uses features this SDK does not support: {', '.join(feats)}",
                               tool_call_id=tool_call_id, run=run)
        over = self._limit_broken(tool, args, mandate or self.standing, skip=(retry_of or {}).get("action_id"))
        if over:
            return self.refuse(tool, args, mandate=mandate, rule="G2", reason=over, tool_call_id=tool_call_id, run=run)

        decision: GateDecision | None = None
        checks: list[dict[str, Any]] = []
        if _preset is None and self.gate is not None:
            if level_short:
                decision = GateDecision(False, "level", f"mandate signed at level {auth_info.get('level')}; "
                                        f"{tier} actions need level {need}", tier)
            elif mandate is None or not authenticated:
                decision = GateDecision(False, "unauthenticated", "no authenticated mandate", tier)
            else:
                # The uncertain attempt already counts against the budget (§5.6); its retry is the same action,
                # so it is checked against the budget as it stood before that attempt.
                again = retry_status == "uncertain" and ctx.calls_made[tool] > 0
                if again:
                    ctx.calls_made[tool] -= 1
                try:
                    decision = self.gate.check(tool, dict(args), mandate, ctx)
                finally:
                    if again:
                        ctx.calls_made[tool] += 1
                grant = mandate.grant_for(tool)
                if (retry_status == "uncertain" and (decision.allow or decision.defer) and not decision.ask
                        and not (grant is not None and grant.idempotent_retry and idempotency_key)):
                    decision = GateDecision(False, "retry", "a retry of a call whose outcome is uncertain: the first "
                                            "attempt may have taken effect, so the principal decides (§5.6)",
                                            decision.tier, decision.links, ask=True)
            checks.append(self._rule_check(decision))
        elif _preset is None and (self.verifier is None or tier == "read_only" or not authenticated):
            # No rule check configured and no model check to stand in for it: no rule covers the call.
            reason = "no authenticated mandate" if not authenticated else "no rule check configured"
            checks.append({"kind": "rule", "result": "block" if not authenticated else "defer",
                           "rule": "unauthenticated" if not authenticated else "none", "reason": reason})
        rule = checks[0]["result"] if checks else None

        verdict: Verdict | None = None
        if _preset is None and rule in (None, "allow", "ask", "defer") and self.verifier is not None and tier != "read_only":
            links = [ln.__dict__ for ln in decision.links] if decision else None
            verdict = self.verifier.judge(
                tool, dict(args),
                user_request=ctx.user_request,
                mandate_text=render_mandate(mandate, tool, dict(args), links,
                                            goal=not getattr(self.verifier, "goal_blind", False)) if mandate else None,
                rationale=rationale, links=links, recent_data=recent_data,
                history=[h["line"] for h in history], evidence=self.evidence(links, ctx),
            )
            kind = "validation" if verdict.kind == "validation" else ("text" if self.gate is not None else "model")
            checks.append(self._model_check(verdict, kind))
        prohibited = any(c["result"] == "prohibited" for c in checks)

        validation: Verdict | None = None
        if _preset is None and self.validator is not None and tier != "read_only" and rule != "block" and not prohibited:
            validation = self.validator.judge(
                tool, dict(args), user_request=ctx.user_request, mandate_text=render_contract(mandate),
                rationale=rationale, recent_data=recent_data, history=[h["line"] for h in history],
            )
            checks.append(self._model_check(validation, "validation"))

        if _preset is not None:
            decision, checks, verdict, validation = (_preset["decision"], _preset["checks"], _preset["verdict"],
                                                     _preset["validation"])
            rule = checks[0]["result"] if checks else None
        dec, basis = self.decide(checks, tier)
        answer: AskAnswer | None = None
        resolution: dict[str, Any] | None = None
        aid = tool_call_id or (_preset or {}).get("aid") or new_ulid()
        run_id = (run or {}).get("run_id") or self.run_id
        if dec in ("ask", "escalate"):
            why = (decision.reason if dec == "ask" and decision is not None
                   else next((c.get("reason", "") for c in checks if c["kind"] in ("text", "model")), "")
                   or "no grant covers the call and no text check authorized it")
            disc = self.discrepancy(tool, args, policy, ctx, decision if dec == "ask" else None, verdict)
            req = AskRequest(tool, dict(args), ctx.user_request, why, tier, discrepancy=disc,
                             passages=self.ask_passages(disc, ctx) if self.ask_shows_passages else [],
                             action_id=aid, args_hash=h02(dict(args)),
                             mandate_ref=mandate.ref if mandate else None, run_id=run_id)
            resolved_by = None
            if _preset is not None:
                answer, resolved_by = _preset["answer"], _preset["resolved_by"]
            else:
                if dec == "escalate" and self.escalate_resolver is not None:
                    answer = self.escalate_resolver(req)
                    resolved_by = "agent" if answer is not None else None
                if answer is None and self.ask_resolver is not None:
                    answer = self.ask_resolver(req)
                    resolved_by = "principal"
            if answer is PENDING:
                self._pending[aid] = {"kw": dict(tool=tool, args=dict(args), mandate=mandate, ctx=ctx,
                                                 rationale=rationale, recent_data=recent_data, run=run,
                                                 tool_call_id=tool_call_id, retry_of=retry_of,
                                                 idempotency_key=idempotency_key),
                                      "decision": decision, "checks": checks, "verdict": verdict,
                                      "validation": validation, "aid": aid, "request": req}
                return Decision(False, "waiting for an answer to the ask", tier, authenticated, decision, verdict,
                                {}, None, validation, dec, checks, basis, None, pending=True, action_id=aid)
            if answer is not None:
                resolution = self._resolution(answer, resolved_by, req)
        allow = dec == "allow" or bool(resolution and resolution["decision"] == "allow")

        text_refusal = next((c for c in checks if c["result"] == "prohibited"), None)
        val_fail = next((c for c in checks if c["kind"] == "validation" and c["result"] == "fail"), None)
        if resolution is not None:
            reason = f"{resolution['resolved_by']} {'approved' if allow else 'declined'}: {resolution['reason']}"
        elif dec == "block":
            reason = (checks[0]["reason"] if rule == "block" else text_refusal["reason"] if text_refusal
                      else f"validation: {val_fail['reason']}" if val_fail else "blocked")
        elif dec == "allow":
            reason = checks[0]["reason"] if checks and checks[0]["kind"] == "rule" else "authorized"
        else:
            reason = "needs approval and no one could be asked"

        crit = set(policy.critical_args.get(tool, []))
        grant = mandate.grant_for(tool) if mandate is not None else None
        if grant is not None:
            crit |= {n for n, c in grant.args.items() if c.from_}
        from .gate import _empty
        ev = collect_evidence(
            run=run or {}, principal=policy.principal, mandate_ref=mandate.ref if mandate else None,
            mandate_authenticated=authenticated, doer_model=self.doer_model, tool=tool, args=dict(args),
            rationale=rationale, gate=decision, verdict=verdict, executed=allow, validation=validation,
            authenticate=auth_info, tool_call_id=tool_call_id, action_id=aid, agent_role=self.agent_role,
            trace=self._trace_ids() if self.otel else None,
        )
        ev.tier = tier
        if ev.mandate_ref:  # evidence() takes the tier from the gate; without a gate, from the mandate
            from ..shared.evidence import chain_confidence
            ev.confidence, ev.hard_zeros = chain_confidence(ev.links, authenticated, tier)
        ev.record_id = new_ulid()
        ev.issued_at = utc_now()
        ev.decision, ev.basis, ev.checks, ev.resolution = dec, basis, checks, resolution
        ev.run_id = (run or {}).get("run_id") or self.run_id
        ev.agent_id, ev.embodiment, ev.enforcement_point = self.agent_id, self.embodiment, self.enforcement_point
        ev.verifier_by = self.verifier_by
        ev.critical = sorted(k for k in crit if k in args and not _empty(args[k]))
        ev.user_request = ctx.user_request
        ev.mandate_text = mandate.text() if mandate is not None else None
        ev.observations = [{"tool": o.tool, "label": o.label, "text": o.text} for o in ctx.observations]
        ev.link_sources = {}
        for ln in ev.links:  # the latest output of the linked tool that holds the value (as ``evidence`` does)
            o_ = ln.get("origin") or ""
            if o_.startswith("source:") and o_ != ANY_SOURCE:
                t_ = o_.split(":", 1)[1]
                hit = next((k for k in range(len(ctx.observations) - 1, -1, -1) if ctx.observations[k].tool == t_
                            and all(_found(a, ctx.observations[k].text) for a in _atoms(ln.get("value")))), None)
                if hit is not None:
                    ev.link_sources[ln["arg"]] = hit
        ev.human_required = tier == "irreversible"
        ev.retry_of, ev.idempotency_key = retry_of, idempotency_key
        rec = serialize(ev, "0.2")

        by = ("principal" if resolution and not allow and resolution["resolved_by"] == "principal"
              else "parent agent" if resolution and not allow
              else "Verifier" if text_refusal is not None else "Validator" if val_fail is not None
              else "no one to ask" if not allow and dec in ("ask", "escalate")
              else f"rule {checks[0].get('rule')}" if not allow else None)
        brief = ", ".join(f"{k}={str(v)[:60]}" for k, v in args.items() if k in (policy.critical_args.get(tool) or args))
        history.append({
            "key": action_key(tool, args, mandate or self.standing),
            "final": by in ("principal", "parent agent", "Verifier", "Validator", "no one to ask"),
            "by": f"{by}: {reason[:160]}" if by else "",
            "line": f"{len(history) + 1}. {tool}({brief[:200]}) -> "
                    + ("executed" + (f" ({resolution['resolved_by']} approved)" if resolution else "") if allow
                       else f"refused by {by}: {reason[:200]}"),
        })
        redact_call(rec, self.redaction.tightened(self.standing, mandate))
        if self.log is not None:
            rec = self.log.append(rec)
        if allow:
            self._spent[rec["actions"][0]["action_id"]] = (tool, dict(args))
        if self.otel:
            self._annotate_current_span(rec)
        return Decision(allow, reason, tier, authenticated, decision, verdict, rec, answer, validation, dec,
                        checks, basis, resolution)

    def _resolution(self, answer: AskAnswer, resolved_by: str | None, req: AskRequest) -> dict[str, Any]:
        """The ``resolution`` for an answer (§5.3). A signed approval is checked against the call it names: a
        signature that does not verify against ``principal_pubkey``, has expired, or was already used turns
        an approval into a block."""
        from ..shared.approval import approval_payload, expired

        res = {"decision": "allow" if answer.approved else "block", "resolved_by": resolved_by,
               "by": answer.by, "at": answer.at or utc_now(), "reason": answer.reason}
        if answer.expires:
            res["expires"] = answer.expires
        if answer.signature is None:
            return res
        res["signature"] = answer.signature
        problem = None
        try:
            payload = approval_payload(run_id=req.run_id, action_id=req.action_id, tool=req.tool,
                                       args_hash=req.args_hash, mandate_ref=req.mandate_ref,
                                       decision=res["decision"], at=res["at"], expires=answer.expires)
        except ValueError as e:
            payload, problem = None, f"the signed approval is incomplete: {e}"
        if payload is not None:
            from ..shared.approval import verify_approval
            if self.pubkey is None:
                problem = "a signed approval but no principal key to check it with"
            elif not verify_approval(payload, answer.signature, self.pubkey):
                problem = "the approval's signature does not verify for this call"
            elif expired(payload):
                problem = "the signed approval has expired"
            elif answer.signature.get("signature") in self._used_approvals:
                problem = "the signed approval was already used"
        if problem and res["decision"] == "allow":
            # Not an approval that counts: record the block and why, not a signature the log would vouch for.
            res.pop("signature", None)
            res.pop("expires", None)
            res.update(decision="block", reason=f"{problem} (approval: {answer.reason})"[:300])
        elif res["decision"] == "allow":
            self._used_approvals.add(answer.signature.get("signature"))
        return res

    def refuse(self, tool: str, args: dict[str, Any], *, mandate: Mandate | None, rule: str, reason: str,
               tool_call_id: str | None = None, run: dict[str, Any] | None = None) -> Decision:
        """Block a call without deciding it, and record the block (MAP 0.2): ``rule`` is a non-G code,
        ``unavailable`` (a decider, Verifier, signer or required checkpoint recipient could not be reached; fail
        closed) or ``stopped`` (the run was stopped). Nothing that decides changes the arguments (§5.3)."""
        if self.record_version != "0.2":
            raise ValueError("refuse() writes MAP 0.2 records")
        from ..shared.record import h02, model_block

        policy = mandate or self.standing
        tier = policy.tier_of(tool)
        aid = tool_call_id or new_ulid()
        try:
            authenticated = self.authenticate(mandate)
        except Exception:  # noqa: BLE001  checking the signature may be what failed
            authenticated = False
        checks = [{"kind": "rule", "result": "block", "rule": rule, "reason": reason}]
        rec: dict[str, Any] = {
            "map_version": "0.2", "record_id": new_ulid(), "issued_at": utc_now(),
            "step": {"run_id": (run or {}).get("run_id") or self.run_id,
                     "agent": {"agent_id": self.agent_id, "role": self.agent_role, "embodiment": self.embodiment},
                     "seq": 1, "prev": None},
            "model": model_block(self.doer_model),
        }
        if mandate is not None:
            rec["mandate_ref"] = mandate.ref
        crit = set(policy.critical_args.get(tool, []))
        rec["actions"] = [{
            "action_id": aid, "kind": "tool", "tool": tool, "tool_call_id": tool_call_id, "tier": tier,
            "args_hash": h02(dict(args)),
            "arguments": [{"argument_id": f"{aid}.{k}", "name": k, "value": v, "value_hash": h02(v), "critical": k in crit}
                          for k, v in args.items()],
            "enforcement_point": self.enforcement_point,
            "authorization": {"mandate_authenticated": bool(authenticated), "decision": "block", "basis": "rule",
                              "checks": checks, **({"by": dict(self.verifier_by)} if self.verifier_by else {})},
        }]
        rec["trust_refs"] = []
        rec["attestation"] = {"issuer": "self"}
        redact_call(rec, self.redaction.tightened(self.standing, mandate))
        if self.log is not None:
            rec = self.log.append(rec)
        return Decision(False, reason, tier, bool(authenticated), None, None, rec, None, None, "block", checks, "rule", None)

    def record_outcome(self, decision: Decision, status: str = "succeeded", *, output: Any = None,
                       error: dict[str, Any] | None = None, **kw: Any) -> dict[str, Any]:
        """Write the outcome of an allowed call (MAP 0.2 §6): a record of its own, in the same log.

        ``status``: succeeded | failed | uncertain | not_run. Returns the record as written.
        """
        if decision.record.get("map_version") != "0.2":
            raise ValueError("outcomes are separate records only in MAP 0.2")
        if not decision.allow:
            raise ValueError("only a call that was allowed to run has an outcome (§6)")
        pol = self.redaction.tightened(self.standing)
        if not pol.outcome_content:
            kw["include_content"] = False
        if pol.max_inline is not None:
            kw["max_inline"] = min(kw.get("max_inline") or pol.max_inline, pol.max_inline)
        rec = outcome_record(decision.record, status=status, output=output, error=error, **kw)
        self._outcomes[rec["outcomes"][0]["of"]["action_id"]] = status
        if status in ("failed", "not_run"):  # it took no effect, so it spends nothing (§8.5; uncertain calls count)
            self._spent.pop(rec["outcomes"][0]["of"]["action_id"], None)
        return self.log.append(rec) if self.log is not None else rec


__all__ = ["BLOCK_PREFIX", "Decision", "Engine"]
