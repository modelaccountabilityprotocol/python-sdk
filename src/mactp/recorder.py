"""Recorder: MAP records without a mandate (the record-only profile, SPEC-0.2 §1.2; mactp 0.2.0).

For gateways, observability tools, agent frameworks and exporters that want to write what agents did as MAP
records (calls, their outcomes, one hash chain per agent, a closing record and a receipt) without adopting
MANDATE.md or running a Verifier:

    rec = mactp.Recorder("runs/today/map.jsonl", agent_id="assistant")
    c = rec.call("send_email", {"to": "team@example.com"}, tool_call_id="call_7", tier="consequential")
    rec.outcome(c, {"message_id": "M-77"})
    receipt = rec.close()            # closing record (§7.5), then the receipt (§7.4)

A writer that decides calls with its own policy engine (a gateway's rules, a Cedar policy) records those
decisions too, naming the policy once (``policy_ref``) and the rule per call:

    rec = mactp.Recorder(path, policy_ref={"engine": "cedar", "id": "acme-agent-policies", "digest": "sha256:…"})
    c = rec.call("send_email", args, decision="block", rule="forbid-external-email")

A record-only log shows what was called, with which arguments, and how it came out. It does not show that a
principal authorized it: that is the accountable profile (``mactp.run``). One log is one profile.
"""

from __future__ import annotations

import warnings
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .shared.record import RecordLog, closing_record, h02, model_block, outcome_record, receipt as log_receipt, record_digest, utc_now
from .shared.ulid import new_ulid

DECISIONS = ("allow", "block", "ask", "escalate")
TIERS = ("read_only", "reversible", "consequential", "irreversible")
STATUSES = ("succeeded", "failed", "uncertain", "not_run")


@dataclass
class Recorded:
    """One recorded call: its record as the log wrote it."""

    record: dict[str, Any]
    status: str | None = None
    outcome: dict[str, Any] | None = field(default=None, repr=False)

    @property
    def action(self) -> dict[str, Any]:
        return self.record["actions"][0]

    @property
    def action_id(self) -> str:
        return self.action["action_id"]

    @property
    def allowed(self) -> bool:
        """True unless the writer's policy decided otherwise (and nobody resolved it to allow)."""
        a = self.action.get("authorization")
        if a is None:
            return True
        return a["decision"] == "allow" or (a.get("resolution") or {}).get("decision") == "allow"

    @property
    def ref(self) -> dict[str, str]:
        return {"record_id": self.record["record_id"], "digest": record_digest(self.record), "action_id": self.action_id}


class Recorder:
    def __init__(self, log: RecordLog | str | Path, *, run_id: str | None = None, agent_id: str = "agent",
                 role: str = "accountable", embodiment: str = "agent", model: str | None = None,
                 policy_ref: dict[str, Any] | None = None, enforcement_point: str = "gateway",
                 include_args: bool = True, max_inline: int | None = 65536, redaction: Any = None,
                 receipt: Callable[[dict[str, Any]], Any] | None = None):
        """``log``: a path or ``RecordLog``. A log that already holds a run continues it (same ``run_id``),
        unless it is closed. ``model``: the agent's model (``provider:model``), when the writer knows it.
        ``policy_ref``: ``{engine, id[, version, digest]}`` of the writer's own policy, when it records decisions.
        ``include_args``: write argument values inline (hashes are always written); ``redaction``: a ``Redaction`` for
        finer choices (named arguments, rationale text); a record that leaves anything out lists it in ``omitted``. ``max_inline``: outputs longer
        than this (JSON characters) are left out, their digest kept (§4.6). ``receipt``: called with the
        receipt at the close; hand it to someone other than the log's writer (§7.4)."""
        self.log = log if isinstance(log, RecordLog) else RecordLog(log)
        if self.log.version not in (None, "0.2"):
            raise ValueError(f"this log holds map_version {self.log.version!r}; a Recorder writes MAP 0.2")
        if self.log.closed:
            raise ValueError(f"run {self.log.run_id!r} in this log is closed; use a new log for a new run")
        if self.log.count and self._accountable():
            raise ValueError("this log is in the accountable profile (its records name a mandate); one log is one profile")
        if policy_ref is not None and not {"engine", "id"} <= set(policy_ref):
            raise ValueError("policy_ref needs at least 'engine' and 'id'")
        self.run_id = self.log.run_id or run_id or new_ulid()
        self.agent = {"agent_id": agent_id, "role": role, "embodiment": embodiment}
        self.model = model
        self.policy_ref = dict(policy_ref) if policy_ref else None
        self.enforcement_point = enforcement_point
        from .shared.redaction import Redaction

        self.redaction = redaction or Redaction(omit=frozenset() if include_args else {"argument_values", "rationale_text"},
                                                max_inline=max_inline)
        self.include_args = include_args
        self.max_inline = self.redaction.max_inline
        self.on_receipt = receipt
        self.receipt: dict[str, Any] | None = None
        self.open: dict[str, Recorded] = {}

    def _accountable(self) -> bool:
        import json
        for line in Path(self.log.path).read_text().splitlines():
            if json.loads(line).get("mandate_ref"):
                return True
        return False

    def _base(self, step_id: str | None, agent: dict[str, Any] | None) -> dict[str, Any]:
        if self.receipt is not None:
            raise RuntimeError("this run is closed; start a new log for more records")
        return {"map_version": "0.2", "record_id": new_ulid(), "issued_at": utc_now(),
                "step": {"run_id": self.run_id, **({"step_id": step_id} if step_id else {}),
                         "agent": dict(agent or self.agent), "seq": 1, "prev": None}}

    # ---------- calls and outcomes ----------

    def call(self, tool: str, args: dict[str, Any], *, tool_call_id: str | None = None, tier: str | None = None,
             decision: str | None = None, rule: str | None = None, reason: str | None = None,
             resolution: dict[str, Any] | None = None, server: dict[str, Any] | None = None,
             retry_of: Recorded | dict[str, str] | None = None, idempotency_key: str | None = None,
             step_id: str | None = None, agent: dict[str, Any] | None = None) -> Recorded:
        """Record one call before it runs. With no ``decision`` the call is recorded, not decided. ``decision``
        (``allow | block | ask | escalate``) records the writer's policy decision; it needs ``policy_ref`` on the
        Recorder, and ``rule`` names the policy rule that decided. ``resolution``: how an ask or escalate was
        resolved (``{decision, resolved_by, by, at, reason}``). ``server``: ``{protocol, name, url}`` of an MCP
        server or other tool host. ``agent``: another agent's ``{agent_id, role, embodiment}``, for a writer
        that records several agents (one chain each)."""
        if tier is not None and tier not in TIERS:
            raise ValueError(f"tier must be one of {TIERS}")
        aid = tool_call_id or new_ulid()
        if aid in self.log.action_ids:
            raise ValueError(f"action_id {aid!r} is already used in this run (§5.1)")
        args = dict(args)
        action: dict[str, Any] = {"action_id": aid, "kind": "tool", "tool": tool, "tool_call_id": tool_call_id}
        if server:
            action["server"] = dict(server)
        if tier:
            action["tier"] = tier
        action["args_hash"] = h02(args)
        action["arguments"] = [{"argument_id": f"{aid}.{k}", "name": k, "value": v,
                                "value_hash": h02(v), "critical": False} for k, v in args.items()]
        action["enforcement_point"] = self.enforcement_point
        if retry_of is not None:
            action["retry_of"] = retry_of.ref if isinstance(retry_of, Recorded) else dict(retry_of)
        if idempotency_key is not None:
            action["idempotency_key"] = idempotency_key
        if decision is not None:
            if decision not in DECISIONS:
                raise ValueError(f"decision must be one of {DECISIONS}")
            if self.policy_ref is None:
                raise ValueError("a recorded decision names the policy that made it: pass policy_ref= to the Recorder")
            check: dict[str, Any] = {"kind": "rule", "result": decision, "rule": rule or "policy"}
            if reason:
                check["reason"] = reason
            auth: dict[str, Any] = {"decision": decision, "basis": "rule", "checks": [check]}
            if resolution is not None:
                auth["resolution"] = dict(resolution)
            action["authorization"] = auth
        rec = self._base(step_id or f"{tool}", agent)
        if self.model:
            rec["model"] = model_block(self.model)
        if decision is not None:
            rec["policy_ref"] = self.policy_ref
        rec["actions"] = [action]
        rec["trust_refs"], rec["attestation"] = [], {"issuer": "self"}
        from .shared.redaction import redact_call

        redact_call(rec, self.redaction)
        c = Recorded(self.log.append(rec))
        if c.allowed:
            self.open[c.action_id] = c
        return c

    def outcome(self, call: Recorded, output: Any = None, *, error: BaseException | dict[str, Any] | None = None,
                status: str | None = None, include_content: bool = True, media_type: str | None = None,
                reported_by: str = "executor") -> dict[str, Any]:
        """Record how a call came out (§6): ``failed`` with an error, else ``succeeded``; pass ``uncertain``
        when it may or may not have taken effect, ``not_run`` when it never ran."""
        if call.status is not None:
            raise ValueError(f"the outcome of {call.action_id} is already recorded ({call.status})")
        if not call.allowed:
            raise ValueError("this call was not allowed to run, so it has no outcome (§6)")
        if isinstance(error, BaseException):
            error = {"type": type(error).__name__, "message": str(error)[:500]}
        status = status or ("failed" if error is not None else "succeeded")
        if status not in STATUSES:
            raise ValueError(f"status must be one of {STATUSES}")
        if media_type is None:
            media_type = "text/plain" if isinstance(output, str) else "application/json"
        if self.receipt is not None:
            raise RuntimeError("this run is closed")
        rec = self.log.append(outcome_record(call.record, status=status, output=output, error=error,
                                             media_type=media_type,
                                             include_content=include_content and self.redaction.outcome_content,
                                             reported_by=reported_by, max_inline=self.max_inline))
        call.status, call.outcome = status, rec
        self.open.pop(call.action_id, None)
        return rec

    # ---------- the end of the run ----------

    def close(self, status: str = "completed", *, error: BaseException | dict[str, Any] | None = None,
              closed_by: str = "executor") -> dict[str, Any] | None:
        """Write the closing record (§7.5) and return the run's receipt (§7.4). ``None`` for an empty log."""
        if self.receipt is not None:
            return self.receipt
        if not self.log.count:
            return None
        if self.open and status == "completed":
            warnings.warn(f"closing run {self.run_id} with {len(self.open)} call(s) that have no outcome", stacklevel=2)
        if isinstance(error, BaseException):
            error = {"type": type(error).__name__, "message": str(error)[:500]}
        self.log.append(closing_record(self.run_id, self.log.root or self.agent, status, closed_by=closed_by, error=error))
        self.receipt = log_receipt(self.log.path)
        if self.on_receipt is not None:
            try:
                self.on_receipt(self.receipt)
            except Exception as e:  # noqa: BLE001  best effort: the receipt can be recomputed from the log
                warnings.warn(f"the receipt for run {self.run_id} was not delivered ({type(e).__name__}: {e})", stacklevel=2)
        return self.receipt

    def checkpoint(self) -> dict[str, Any] | None:
        """A receipt of the log so far (§7.5), to hand out during the run."""
        return log_receipt(self.log.path) if self.log.count else None

    def __enter__(self) -> "Recorder":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        self.close("aborted", error=exc) if exc is not None else self.close()
        return False


__all__ = ["Recorded", "Recorder"]
