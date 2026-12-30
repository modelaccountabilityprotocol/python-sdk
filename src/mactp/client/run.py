"""Run: one accountable run around a tool loop you control (SDK 0.2.0, conformance level 1).

    run = mactp.run(request, mandate="MANDATE.md", key="principal.pem", verifier="openai:gpt-4.1",
                    log="runs/today/map.jsonl")
    call = run.before("send_money", {"recipient": ..., "amount": ...})    # writes the call and its decision
    if call.allowed:
        try:
            out = send_money(...)
        except Exception as e:
            run.after(call, error=e)                                       # outcome: failed
            raise
        run.after(call, out)                                               # outcome: succeeded
    else:
        tell_the_model(call.message)

or, for a plain function, ``run.call("send_money", send_money, args)`` / the ``@run.tool`` decorator,
which do the same and raise ``Blocked`` for a call that may not run.

A Run holds the run's context (the request, and every tool output it was given, which the rules trace
values to) and asks a ``Decider`` to decide each call: the in-process ``server.Engine`` today, a remote
Verifier later, without changing this code. It writes one outcome per allowed call (``after``, ``skip`` for
not_run), retries that name the call they retry (``retry_of``, §5.6), and ``recover()``, which writes
``uncertain`` for every allowed call in the log that has no outcome, for example after a crash. The log is
the store: a Run reopened on the same log continues the run's chain, finds its open calls there, and rebuilds
what the checks need (call budgets, tool outputs, refused actions) from the records (0.2.0a2).

``close()`` writes the run's closing record (§7.5) and returns its receipt: the digest of each agent's last record, which commits to every
record before it (§7.4). Hand it to the principal (``receipt=`` on ``mactp.run``): whoever holds it can tell
whether the log was changed afterwards (``mactp verify-log map.jsonl --receipt receipt.json``). ``with
mactp.run(...) as run:`` closes the run on the way out, also when the block raises (``aborted``, with the error).

Checkpoints (0.2.0, §7.5): with ``checkpoint=`` a receipt of the log so far is handed out after every allowed
consequential or irreversible call is written (before it runs). Delivery is best effort; when the standing
mandate says ``record.checkpoint: required``, consequential and irreversible calls are blocked (rule
``unavailable``) while a checkpoint is still undelivered. The run fails closed: if the decider raises, the call is
blocked and recorded with rule ``unavailable``. ``stop(reason)`` blocks every later call (rule ``stopped``).

Named ``Run`` on Dec 13, 2026 (was ``Guard`` for one day): it is the client's handle on one accountable run,
the run that ``step.run_id`` names in every record.
"""

from __future__ import annotations

import functools
import inspect
import json
import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from ..shared.context import Observation, RunContext
from ..shared.decider import Decider, DecisionLike
from ..shared.ask import AskAnswer
from ..shared.mandate import Mandate
from ..shared.record import closing_record, outcome_record, receipt as log_receipt, record_digest

STATUSES = ("succeeded", "failed", "uncertain", "not_run")
SEVERE = ("consequential", "irreversible")


class Blocked(Exception):
    """A call the mandate does not let run. ``.call.message`` is the text to hand back to the model."""

    def __init__(self, call: "Call"):
        super().__init__(call.message)
        self.call = call


@dataclass
class Call:
    """One proposed call, as decided and written; ``status`` and ``outcome`` once ``after`` ran."""

    tool: str
    args: dict[str, Any]
    decision: DecisionLike
    status: str | None = None
    outcome: dict[str, Any] | None = None

    @property
    def allowed(self) -> bool:
        return self.decision.allow

    @property
    def record(self) -> dict[str, Any]:
        return self.decision.record

    @property
    def pending(self) -> bool:
        """The ask went out and no answer came yet (the resolver returned ``PENDING``); nothing is written.
        Answer it with ``run.resume(call, answer)``."""
        return bool(getattr(self.decision, "pending", False))

    @property
    def action_id(self) -> str:
        if self.pending:
            return self.decision.action_id
        return self.record["actions"][0]["action_id"]

    @property
    def ref(self) -> dict[str, str]:
        """The call ref other records use to name this call (§5.1)."""
        return {"record_id": self.record["record_id"], "digest": record_digest(self.record), "action_id": self.action_id}

    @property
    def message(self) -> str:
        return "" if self.allowed else self.decision.block_message()


def _text(output: Any) -> str:
    return output if isinstance(output, str) else json.dumps(output, default=str, ensure_ascii=False)


def _allowed(action: dict[str, Any]) -> bool:
    a = action.get("authorization") or {}
    return a.get("decision") == "allow" or (a.get("resolution") or {}).get("decision") == "allow"


class Run:
    def __init__(self, decider: Decider, *, receipt: Callable[[dict[str, Any]], Any] | None = None,
                 checkpoint: Callable[[dict[str, Any]], Any] | None = None, max_inline: int | None = 65536,
                 roles: Any = None):
        """``receipt``: called with the run's receipt when it is closed, to hand it to someone other than the
        log's writer (the principal, a witness). Best effort: if it raises, ``close()`` warns and still returns
        the receipt, which can always be computed again from the log.

        ``checkpoint``: called with a receipt of the log so far after every allowed consequential or irreversible
        call is written, and with the receipt at the close when there is no ``receipt`` callable (§7.5)."""
        if decider.record_version != "0.2":
            raise ValueError("a Run writes MAP 0.2 records; this decider writes " + repr(decider.record_version))
        self.decider = decider
        self.ctx: RunContext | None = None
        self.mandate: Mandate | None = None
        self.open: dict[str, Call] = {}  # allowed calls with no outcome yet, by action_id
        self.on_receipt = receipt
        self.receipt: dict[str, Any] | None = None  # set by close()
        self.on_checkpoint = checkpoint
        self.max_inline = max_inline
        self.roles = roles  # a RoleMap, when given: who this run's agent is and which Verifier checks it  # outputs longer than this (JSON characters) are left out, digest kept (§4.6)
        self.checkpoint_pending = False  # a checkpoint could not be delivered yet
        self.stopped: str | None = None  # the reason, once stop() was called

    @property
    def run_id(self) -> str:
        return self.decider.run_id

    # ---------- the run ----------

    def start(self, request: str, mandate: Mandate | None, *, run_id: str | None = None) -> "Run":
        """Begin (or resume) the run: the principal's request and the mandate the calls are checked against.

        With no ``run_id``, a log that already holds a run continues that run.
        """
        self.ctx = RunContext(request)
        self.mandate = mandate
        log = getattr(self.decider, "log", None)
        if run_id is not None:
            self.decider.run_id = run_id
        elif log is not None and getattr(log, "run_id", None) is not None:
            self.decider.run_id = log.run_id
        recs = self._records()
        if recs:
            self._resume(recs)
        return self

    def _records(self) -> list[dict[str, Any]]:
        log = getattr(self.decider, "log", None)
        p = Path(log.path) if log is not None and getattr(log, "path", None) is not None else None
        return [json.loads(x) for x in p.read_text().splitlines()] if p is not None and p.exists() else []

    def _resume(self, recs: list[dict[str, Any]]) -> None:
        """A log that already holds this run: rebuild the run context from it, as ``after`` built it the first
        time. Succeeded and uncertain calls count against budgets; a succeeded call's output, if it was written
        inline, is something later calls can trace values to (a redacted output is not, so its values block on
        the rules). The decider rebuilds its own state (refused actions, outcomes) from the same records."""
        ctx = self._ctx()
        calls = {a["action_id"]: (a["tool"], {x["name"]: x.get("value") for x in a.get("arguments") or []})
                 for r in recs for a in r.get("actions") or []}
        for r in recs:
            for o in r.get("outcomes") or []:
                tool, args = calls.get(o["of"]["action_id"], (None, None))
                if tool is None:
                    continue
                if o["status"] in ("succeeded", "uncertain"):
                    ctx.calls_made[tool] += 1
                content = (o.get("output") or {}).get("content")
                if o["status"] == "succeeded" and content is not None:
                    ctx.observations.append(Observation(tool, _text(content), args))
        resume = getattr(self.decider, "resume", None)
        if callable(resume):
            resume(recs, mandate=self.mandate)

    def _ctx(self) -> RunContext:
        if self.ctx is None:
            raise RuntimeError("call run.start(request, mandate) first (mactp.run(...) does it for you)")
        return self.ctx

    def before(self, tool: str, args: dict[str, Any], *, tool_call_id: str | None = None, rationale: str = "",
               retry_of: "Call | dict[str, str] | None" = None, idempotency_key: str | None = None) -> Call:
        """Decide the call and write it, before it runs. Run it only if ``call.allowed``.

        ``retry_of``: the call this one retries (its ``Call`` or ref), whose outcome must be ``uncertain`` or
        ``failed``. A retry of an uncertain call is put to the principal unless the grant sets
        ``idempotent_retry`` and you pass an ``idempotency_key`` (§5.6)."""
        if self.receipt is not None:
            raise RuntimeError("this run is closed; start a new run for more calls")
        ref = retry_of.ref if isinstance(retry_of, Call) else retry_of
        ctx = self._ctx()
        tier = self._tier(tool)
        if self.stopped is not None:
            return self._refuse(tool, args, "stopped", f"the run was stopped: {self.stopped}", tool_call_id)
        need = self._verify_needed(tier)
        if need:
            return self._refuse(tool, args, "verifier", f"this {tier} call needs an independent Verifier: {need}", tool_call_id)
        if self.checkpoint_pending and self._required() and tier in SEVERE and not self._deliver_checkpoint():
            return self._refuse(tool, args, "unavailable",
                                "a required checkpoint could not be delivered (record.checkpoint: required)", tool_call_id)
        try:
            d = self.decider.evaluate(tool, dict(args), mandate=self.mandate, ctx=ctx, rationale=rationale,
                                      tool_call_id=tool_call_id, retry_of=ref, idempotency_key=idempotency_key)
        except ValueError:
            raise  # a mistake in the call (a bad retry_of): the caller's to fix, not an outage
        except Exception as e:  # noqa: BLE001  fail closed (Dec 13): the call never runs, and the block is recorded
            return self._refuse(tool, args, "unavailable", f"the decider failed: {type(e).__name__}: {e}"[:300],
                                tool_call_id)
        call = Call(tool, dict(args), d)
        if call.allowed:
            self.open[call.action_id] = call
            if self.on_checkpoint is not None and (d.record["actions"][0].get("tier") in SEVERE):
                self._deliver_checkpoint()
        return call

    def resume(self, call: Call, answer: "AskAnswer", *, resolved_by: str = "principal") -> Call:
        """Answer a pending call (Dec 30): the engine decides it with ``answer`` (a signed approval is checked
        against the call) and writes its record. Run the returned call only if ``.allowed``."""
        if not call.pending:
            raise ValueError("this call is not waiting for an answer")
        if self.receipt is not None:
            raise RuntimeError("this run is closed; start a new run for more calls")
        if self.stopped is not None:
            self.decider._pending.pop(call.action_id, None)
            return self._refuse(call.tool, call.args, "stopped", f"the run was stopped: {self.stopped}", call.action_id)
        d = self.decider.answer(call.action_id, answer, resolved_by=resolved_by)
        out = Call(call.tool, dict(call.args), d)
        if out.allowed:
            self.open[out.action_id] = out
        return out

    def stop(self, reason: str = "stopped by the operator") -> None:
        """Block every later call in this run (rule ``stopped``); calls already allowed are not affected."""
        self.stopped = reason

    def _tier(self, tool: str) -> str:
        policy = self.mandate or getattr(self.decider, "standing", None)
        return policy.tier_of(tool) if policy is not None else "consequential"

    def _verify_needed(self, tier: str) -> str:
        """Spec §8.2 `verify`: why this tier's Verifier is not independent enough (empty when it is, or not required)."""
        ms = [self.mandate, getattr(self.decider, "standing", None)]
        if not any(m is not None and (getattr(m, "verify", None) or {}).get(tier) == "independent" for m in ms):
            return ""
        if self.roles is None:
            return "no Verifier is named (pass roles=RoleMap(..., verifier=AgentRef(...)))"
        why = self.roles.independence()
        used = getattr(getattr(self.decider, "verifier", None), "model", None)  # the model that actually checks
        if used is not None and not isinstance(used, str) and getattr(used, "provider", None):
            used = f"{used.provider}:{getattr(used, 'model', '')}"  # a ModelSpec
        agent_model = self.roles.responsible.model or getattr(self.decider, "doer_model", None)
        if isinstance(used, str) and ":" in used and agent_model and ":" in agent_model \
                and used.split(":", 1)[0] == agent_model.split(":", 1)[0] and not any("provider" in w for w in why):
            why.append(f"the model that checks ({used}) is from the agent's provider")
        return "; ".join(why)

    def _required(self) -> bool:
        ms = [self.mandate, getattr(self.decider, "standing", None)]
        return any(m is not None and getattr(m, "checkpoint_required", False) for m in ms)

    def _refuse(self, tool: str, args: dict[str, Any], rule: str, reason: str, tool_call_id: str | None) -> Call:
        refuse = getattr(self.decider, "refuse", None)
        if not callable(refuse):  # a decider that cannot record a block: nothing runs, and the caller is told
            raise RuntimeError(f"call to {tool!r} blocked ({rule}): {reason}; this decider cannot record the block")
        d = refuse(tool, dict(args), mandate=self.mandate, rule=rule, reason=reason, tool_call_id=tool_call_id)
        return Call(tool, dict(args), d)

    def _deliver_checkpoint(self) -> bool:
        """Hand a receipt of the log so far to ``checkpoint``. True if delivered (or nothing to deliver to)."""
        if self.on_checkpoint is None:
            return True
        log = getattr(self.decider, "log", None)
        if log is None or getattr(log, "path", None) is None or not Path(log.path).exists():
            return True
        try:
            self.on_checkpoint(log_receipt(log.path))
        except Exception as e:  # noqa: BLE001  best effort unless the mandate requires delivery
            self.checkpoint_pending = True
            warnings.warn(f"checkpoint for run {self.run_id} not delivered ({type(e).__name__}: {e})"
                          + ("; consequential and irreversible calls are blocked until it is" if self._required() else ""),
                          stacklevel=3)
            return False
        self.checkpoint_pending = False
        return True

    def after(self, call: Call, output: Any = None, *, error: BaseException | dict[str, Any] | None = None,
              status: str | None = None, include_content: bool = True, media_type: str | None = None) -> dict[str, Any]:
        """Write the call's outcome. ``status`` defaults to ``failed`` with an error, else ``succeeded``; pass
        ``uncertain`` when you cannot tell whether it took effect (a timeout, a lost connection).

        A succeeded call's output becomes something later calls can trace values to (a designated source, if
        the mandate names the tool as one). Succeeded and uncertain calls count against call budgets.
        """
        if not call.allowed:
            raise ValueError("this call was not allowed to run, so it has no outcome")
        if call.status is not None:
            raise ValueError(f"the outcome of {call.action_id} is already written ({call.status})")
        if isinstance(error, BaseException):
            error = {"type": type(error).__name__, "message": str(error)}
        status = status or ("failed" if error is not None else "succeeded")
        if status not in STATUSES:
            raise ValueError(f"status must be one of {STATUSES}")
        if media_type is None and output is not None:
            media_type = "text/plain" if isinstance(output, str) else "application/json"
        omit = set(((self.mandate.record if self.mandate is not None else {}) or {}).get("omit") or [])
        if "outcome_content" in omit:  # a standing mandate may tighten the recorder's policy, never loosen it (§4.6)
            include_content = False
        rec = self.decider.record_outcome(call.decision, status, output=output, error=error,
                                          include_content=include_content, media_type=media_type or "application/json",
                                          max_inline=self.max_inline)
        call.status, call.outcome = status, rec
        self.open.pop(call.action_id, None)
        ctx = self._ctx()
        if status == "succeeded" and output is not None:
            ctx.observations.append(Observation(call.tool, _text(output), call.args))
        if status in ("succeeded", "uncertain"):
            ctx.calls_made[call.tool] += 1
        return rec

    def skip(self, call: Call) -> dict[str, Any]:
        """An allowed call that was not run after all (``not_run``)."""
        return self.after(call, status="not_run")

    def call(self, tool: str, fn: Callable[..., Any], args: dict[str, Any], **before_kw: Any) -> Any:
        """``before``, then ``fn(**args)`` if allowed, then ``after``. Raises ``Blocked`` if not allowed;
        re-raises ``fn``'s exception after writing ``failed``."""
        c = self.before(tool, args, **before_kw)
        if not c.allowed:
            raise Blocked(c)
        try:
            out = fn(**args)
        except Exception as e:
            self.after(c, error=e)
            raise
        self.after(c, out)
        return out

    def tool(self, fn: Callable[..., Any] | None = None, *, name: str | None = None):
        """Decorator: every call of the function goes through ``call`` under the tool name (default: its name)."""
        def wrap(f: Callable[..., Any]) -> Callable[..., Any]:
            sig = inspect.signature(f)

            @functools.wraps(f)
            def guarded(*a: Any, **kw: Any) -> Any:
                bound = sig.bind(*a, **kw)
                bound.apply_defaults()
                return self.call(name or f.__name__, f, dict(bound.arguments))
            return guarded
        return wrap(fn) if fn is not None else wrap

    # ---------- recovery ----------

    def recover(self, *, close: bool = False) -> list[dict[str, Any]]:
        """Write ``uncertain`` (``reported_by: recovery``) for every allowed call that has no outcome.

        With a log this process can read, the open calls are read from it, so this works in a new process
        after a crash; otherwise, the calls this Run has open. Returns the outcome records written. Retry a
        recovered call with ``before(..., retry_of=ref)``, where ``ref`` is the call's
        ``{record_id, digest, action_id}``.

        ``close=True``: the run is not going on; write the closing record (``recovered``, ``closed_by:
        recovery``, §7.5) after marking the open calls, and set ``self.receipt``. Leave it ``False`` to continue
        the run (retries, reconciliation) and close it later with ``close()``.
        """
        log = getattr(self.decider, "log", None)
        written: list[dict[str, Any]] = []
        if log is None:
            for c in list(self.open.values()):
                written.append(self.after(c, status="uncertain"))
            return written
        if getattr(log, "closed", False):
            return written
        recs = [json.loads(x) for x in Path(log.path).read_text().splitlines()] if Path(log.path).exists() else []
        done = {(o["of"]["record_id"], o["of"]["action_id"]) for r in recs for o in r.get("outcomes") or []}
        for r in recs:
            for a in r.get("actions") or []:
                if _allowed(a) and (r["record_id"], a["action_id"]) not in done:
                    written.append(log.append(outcome_record(r, a["action_id"], "uncertain", reported_by="recovery")))
                    self.open.pop(a["action_id"], None)
                    if self.ctx is not None:  # an uncertain call has consumed its authority (§5.6)
                        self.ctx.calls_made[a["tool"]] += 1
        if close:
            self.close("recovered", closed_by="recovery")
        return written

    # ---------- closing and the receipt (§7.4; 0.2.0a2) ----------

    def close(self, status: str = "completed", *, error: BaseException | dict[str, Any] | None = None,
              closed_by: str = "executor") -> dict[str, Any] | None:
        """Write the closing record (§7.5: ``completed``, ``aborted`` with ``error``, or ``recovered``) and return
        the run's receipt: ``{map_receipt, run_id, heads: [{agent_id, seq, digest}], issued_at}``, the digest of
        each agent's last record, the closing record included. Later calls are refused. Calls still open
        (allowed, no outcome) are left as they are; ``recover()`` marks them uncertain. Calling it again returns
        the same receipt. ``None`` when the run keeps no log this process can read (nothing to commit to)."""
        if self.receipt is not None:
            return self.receipt
        log = getattr(self.decider, "log", None)
        if log is None or getattr(log, "path", None) is None or not Path(log.path).exists():
            return None
        if self.open and status == "completed":
            warnings.warn(f"closing run {self.run_id} with {len(self.open)} call(s) that have no outcome; "
                          "write one (after / skip) or run recover()", stacklevel=2)
        if isinstance(error, BaseException):
            error = {"type": type(error).__name__, "message": str(error)[:500]}
        if not getattr(log, "closed", False):
            agent = getattr(log, "root", None) or {"agent_id": getattr(self.decider, "agent_id", "assistant"),
                                                   "role": getattr(self.decider, "agent_role", "responsible"),
                                                   "embodiment": getattr(self.decider, "embodiment", "agent")}
            log.append(closing_record(self.run_id, agent, status, closed_by=closed_by, error=error))
        self.receipt = log_receipt(log.path)
        deliver = self.on_receipt or self.on_checkpoint
        if deliver is not None:
            try:
                deliver(self.receipt)
            except Exception as e:  # noqa: BLE001  best effort (Dec 15): the receipt can be recomputed
                warnings.warn(f"the receipt for run {self.run_id} was not delivered ({type(e).__name__}: {e}); "
                              "it is returned by close() and can be recomputed from the log", stacklevel=2)
        return self.receipt

    def __enter__(self) -> "Run":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        if exc is not None:
            self.close("aborted", error=exc)
        else:
            self.close()
        return False  # never swallow the block's exception


__all__ = ["Blocked", "Call", "Run", "STATUSES"]
