"""An ask: the engine needs the principal's approval before an action runs.

Shared types, so the checking side (``server``) can raise an ask and the principal's side
(``client``) can answer it without either importing the other.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass
class AskRequest:
    tool: str
    args: dict[str, Any]
    user_request: str
    why: str  # the gate's or Verifier's reason for asking
    tier: str
    # What differs from the mandate, and nothing more: per critical value, where it came from and what was
    # allowed. Names the source tool but does not quote data, so an injection in that data cannot address
    # the principal. ``passages`` is filled only when the engine is built with ask_shows_passages=True
    # (Nov 30, 2026: the text around each value that came from tool output, for a briefed principal).
    discrepancy: list[dict[str, Any]] = field(default_factory=list)
    passages: list[dict[str, Any]] = field(default_factory=list)
    # Dec 30, 2026: what a signed approval binds to (spec §5.3). Sign ``approval_payload`` of these, the
    # decision, ``at`` and ``expires`` (``mactp.shared.approval``).
    action_id: str | None = None
    args_hash: str | None = None
    mandate_ref: str | None = None
    run_id: str | None = None


@dataclass
class AskAnswer:
    approved: bool
    reason: str
    by: str  # "deny_all" | "approve_all" | "simulated:<model>" | "human"
    call_id: str | None = None
    usage: dict[str, Any] = field(default_factory=dict)
    # Dec 30, 2026: a signed approval (§5.3): when it was given, when it expires, and the detached JWS.
    at: str | None = None
    expires: str | None = None
    signature: dict[str, Any] | None = None


class _Pending:
    """Returned by a resolver that cannot answer now (the principal is asked out of band). The engine writes
    nothing and returns a pending decision; answer it later with ``run.resume(call, answer)``."""

    _it = None

    def __new__(cls):
        if cls._it is None:
            cls._it = super().__new__(cls)
        return cls._it

    def __repr__(self) -> str:
        return "PENDING"


PENDING = _Pending()


AskResolver = Callable[[AskRequest], AskAnswer]

__all__ = ["PENDING", "AskAnswer", "AskRequest", "AskResolver"]
