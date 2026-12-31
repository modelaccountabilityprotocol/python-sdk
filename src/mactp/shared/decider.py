"""The decider interface: what a ``client.Run`` needs from whoever decides its calls (Dec 13, 2026).

The in-process ``server.Engine`` implements it today; a remote Verifier service (``Verifier.remote(url)``,
MP-0003) will implement it next, so a client does not change when its checks move out of its process.
Defined here, in ``shared``, so ``client`` never imports ``server``.
"""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable

from .context import RunContext
from .mandate import Mandate


class DecisionLike(Protocol):
    """One decided call: whether it may run, and the record written for it."""

    allow: bool
    record: dict[str, Any]

    def block_message(self) -> str: ...


@runtime_checkable
class Decider(Protocol):
    """Decides proposed calls and writes MAP 0.2 records.

    ``evaluate`` decides one call and writes it; ``record_outcome`` writes the outcome of an allowed call.
    Optional: ``resume(records, mandate=...)``, called by ``Run.start`` when the log already holds the run, to
    rebuild the decider's own state (refused actions, outcomes) from the records (0.2.0a2).
    Optional: ``refuse(tool, args, *, mandate, rule, reason, tool_call_id)``, which records a block without
    deciding (rule ``unavailable`` or ``stopped``, 0.2.0); without it, ``Run`` raises instead of recording.
    ``log`` is the record log when the decider keeps one this process can read (``None`` otherwise);
    ``run_id`` names the run its records belong to.
    """

    record_version: str
    run_id: str
    log: Any

    def evaluate(self, tool: str, args: dict[str, Any], *, mandate: Mandate | None, ctx: RunContext,
                 rationale: str = "", tool_call_id: str | None = None, retry_of: dict[str, str] | None = None,
                 idempotency_key: str | None = None) -> DecisionLike: ...

    def record_outcome(self, decision: Any, status: str = "succeeded", *, output: Any = None,
                       error: dict[str, Any] | None = None, **kw: Any) -> dict[str, Any]: ...


__all__ = ["Decider", "DecisionLike"]
