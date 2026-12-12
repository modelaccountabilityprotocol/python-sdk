"""Guard: put MAP around a tool loop you control (SDK 0.2.0, conformance level 1).

    guard = Guard(engine).start(request, mandate)
    call = guard.before("send_money", {"recipient": ..., "amount": ...})   # writes the call and its decision
    if call.allowed:
        try:
            out = send_money(...)
        except Exception as e:
            guard.after(call, error=e)                                     # outcome: failed
            raise
        guard.after(call, out)                                             # outcome: succeeded
    else:
        tell_the_model(call.message)

or, for a plain function, ``guard.run("send_money", send_money, args)`` / the ``@guard.tool`` decorator,
which do the same and raise ``Blocked`` for a call that may not run.

What the Guard adds to the Engine: the run's context (the request, and every tool output it was given,
which the gate traces values to); one outcome per allowed call (``after``, ``skip`` for not_run); retries
that name the call they retry (``retry_of``, §5.6); and ``recover()``, which writes ``uncertain`` for every
allowed call in the log that has no outcome, for example after a crash. The log is the store: a Guard
reopened on the same log continues the run's chain and finds its open calls there.

The Guard runs the checks in process, so it lives beside ``server`` rather than in ``client``.
"""

from __future__ import annotations

import functools
import inspect
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .server.engine import Decision, Engine
from .server.gate import Observation, RunContext
from .shared.mandate import Mandate
from .shared.record import outcome_record, record_digest

STATUSES = ("succeeded", "failed", "uncertain", "not_run")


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
    decision: Decision
    status: str | None = None
    outcome: dict[str, Any] | None = None

    @property
    def allowed(self) -> bool:
        return self.decision.allow

    @property
    def record(self) -> dict[str, Any]:
        return self.decision.record

    @property
    def action_id(self) -> str:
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


class Guard:
    def __init__(self, engine: Engine):
        if engine.record_version != "0.2":
            raise ValueError("the Guard writes MAP 0.2 records; this engine writes " + repr(engine.record_version))
        self.engine = engine
        self.ctx: RunContext | None = None
        self.mandate: Mandate | None = None
        self.open: dict[str, Call] = {}  # allowed calls with no outcome yet, by action_id

    # ---------- the run ----------

    def start(self, request: str, mandate: Mandate | None, *, run_id: str | None = None) -> "Guard":
        """Begin (or resume) a run: the principal's request and the task mandate the calls are checked against.

        With no ``run_id``, a log that already holds a run continues that run.
        """
        self.ctx = RunContext(request)
        self.mandate = mandate
        log = self.engine.log
        if run_id is not None:
            self.engine.run_id = run_id
        elif log is not None and log.run_id is not None:
            self.engine.run_id = log.run_id
        return self

    def _ctx(self) -> RunContext:
        if self.ctx is None:
            raise RuntimeError("call guard.start(request, mandate) first")
        return self.ctx

    def before(self, tool: str, args: dict[str, Any], *, tool_call_id: str | None = None, rationale: str = "",
               retry_of: "Call | dict[str, str] | None" = None, idempotency_key: str | None = None) -> Call:
        """Decide the call and write it, before it runs. Run it only if ``call.allowed``."""
        ref = retry_of.ref if isinstance(retry_of, Call) else retry_of
        d = self.engine.evaluate(tool, dict(args), mandate=self.mandate, ctx=self._ctx(), rationale=rationale,
                                 tool_call_id=tool_call_id, retry_of=ref, idempotency_key=idempotency_key)
        call = Call(tool, dict(args), d)
        if call.allowed:
            self.open[call.action_id] = call
        return call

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
        rec = self.engine.record_outcome(call.decision, status, output=output, error=error,
                                         include_content=include_content, media_type=media_type or "application/json")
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

    def run(self, tool: str, fn: Callable[..., Any], args: dict[str, Any], **before_kw: Any) -> Any:
        """``before``, then ``fn(**args)`` if allowed, then ``after``. Raises ``Blocked`` if not allowed;
        re-raises ``fn``'s exception after writing ``failed``."""
        call = self.before(tool, args, **before_kw)
        if not call.allowed:
            raise Blocked(call)
        try:
            out = fn(**args)
        except Exception as e:
            self.after(call, error=e)
            raise
        self.after(call, out)
        return out

    def tool(self, fn: Callable[..., Any] | None = None, *, name: str | None = None):
        """Decorator: every call of the function goes through ``run`` under the tool name (default: its name)."""
        def wrap(f: Callable[..., Any]) -> Callable[..., Any]:
            sig = inspect.signature(f)

            @functools.wraps(f)
            def guarded(*a: Any, **kw: Any) -> Any:
                bound = sig.bind(*a, **kw)
                bound.apply_defaults()
                return self.run(name or f.__name__, f, dict(bound.arguments))
            return guarded
        return wrap(fn) if fn is not None else wrap

    # ---------- recovery ----------

    def recover(self) -> list[dict[str, Any]]:
        """Write ``uncertain`` (``reported_by: recovery``) for every allowed call that has no outcome.

        With a log, the open calls are read from it, so this works in a new process after a crash; without
        one, the calls this Guard has open. Returns the outcome records written. Retry a recovered call with
        ``before(..., retry_of=ref)``, where ``ref`` is the call's ``{record_id, digest, action_id}``.
        """
        log = self.engine.log
        written: list[dict[str, Any]] = []
        if log is None:
            for call in list(self.open.values()):
                written.append(self.after(call, status="uncertain"))
            return written
        recs = [json.loads(x) for x in Path(log.path).read_text().splitlines()] if Path(log.path).exists() else []
        done = {(o["of"]["record_id"], o["of"]["action_id"]) for r in recs for o in r.get("outcomes") or []}
        for r in recs:
            for a in r.get("actions") or []:
                if _allowed(a) and (r["record_id"], a["action_id"]) not in done:
                    written.append(log.append(outcome_record(r, a["action_id"], "uncertain", reported_by="recovery")))
                    self.open.pop(a["action_id"], None)
        return written


__all__ = ["Blocked", "Call", "Guard", "STATUSES"]
