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

``close()`` ends the run and returns its receipt: the digest of each agent's last record, which commits to every
record before it (§7.4). Hand it to the principal (``receipt=`` on ``mactp.run``): whoever holds it can tell
whether the log was changed afterwards (``mactp verify-log map.jsonl --receipt receipt.json``). ``with
mactp.run(...) as run:`` closes the run on the way out, also when the block raises.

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
from ..shared.mandate import Mandate
from ..shared.record import outcome_record, receipt as log_receipt, record_digest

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


class Run:
    def __init__(self, decider: Decider, *, receipt: Callable[[dict[str, Any]], Any] | None = None):
        """``receipt``: called with the run's receipt when it is closed, to hand it to someone other than the
        log's writer (the principal, a witness). Best effort: if it raises, ``close()`` warns and still returns
        the receipt, which can always be computed again from the log."""
        if decider.record_version != "0.2":
            raise ValueError("a Run writes MAP 0.2 records; this decider writes " + repr(decider.record_version))
        self.decider = decider
        self.ctx: RunContext | None = None
        self.mandate: Mandate | None = None
        self.open: dict[str, Call] = {}  # allowed calls with no outcome yet, by action_id
        self.on_receipt = receipt
        self.receipt: dict[str, Any] | None = None  # set by close()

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
        d = self.decider.evaluate(tool, dict(args), mandate=self.mandate, ctx=self._ctx(), rationale=rationale,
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
        rec = self.decider.record_outcome(call.decision, status, output=output, error=error,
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

    def recover(self) -> list[dict[str, Any]]:
        """Write ``uncertain`` (``reported_by: recovery``) for every allowed call that has no outcome.

        With a log this process can read, the open calls are read from it, so this works in a new process
        after a crash; otherwise, the calls this Run has open. Returns the outcome records written. Retry a
        recovered call with ``before(..., retry_of=ref)``, where ``ref`` is the call's
        ``{record_id, digest, action_id}``.
        """
        log = getattr(self.decider, "log", None)
        written: list[dict[str, Any]] = []
        if log is None:
            for c in list(self.open.values()):
                written.append(self.after(c, status="uncertain"))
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
        return written

    # ---------- closing and the receipt (§7.4; 0.2.0a2) ----------

    def close(self) -> dict[str, Any] | None:
        """End the run and return its receipt: ``{map_receipt, run_id, heads: [{agent_id, seq, digest}],
        issued_at}``, the digest of each agent's last record. Later calls are refused. Calls still open (allowed,
        no outcome) are left as they are; ``recover()`` marks them uncertain. Calling it again returns the same
        receipt. ``None`` when the run keeps no log this process can read (nothing to commit to)."""
        if self.receipt is not None:
            return self.receipt
        log = getattr(self.decider, "log", None)
        if log is None or getattr(log, "path", None) is None or not Path(log.path).exists():
            return None
        if self.open:
            warnings.warn(f"closing run {self.run_id} with {len(self.open)} call(s) that have no outcome; "
                          "write one (after / skip) or run recover()", stacklevel=2)
        self.receipt = log_receipt(log.path)
        if self.on_receipt is not None:
            try:
                self.on_receipt(self.receipt)
            except Exception as e:  # noqa: BLE001  best effort (Dec 15): the receipt can be recomputed
                warnings.warn(f"the receipt for run {self.run_id} was not delivered ({type(e).__name__}: {e}); "
                              "it is returned by close() and can be recomputed from the log", stacklevel=2)
        return self.receipt

    def __enter__(self) -> "Run":
        return self

    def __exit__(self, *exc: Any) -> bool:
        self.close()
        return False  # never swallow the block's exception


__all__ = ["Blocked", "Call", "Run", "STATUSES"]
