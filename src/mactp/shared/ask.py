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


@dataclass
class AskAnswer:
    approved: bool
    reason: str
    by: str  # "deny_all" | "approve_all" | "simulated:<model>" | "human"
    call_id: str | None = None
    usage: dict[str, Any] = field(default_factory=dict)


AskResolver = Callable[[AskRequest], AskAnswer]

__all__ = ["AskAnswer", "AskRequest", "AskResolver"]
