"""The run context: what the checks may consult for one run. Shared, so the checked side (``client.Run``)
can build it and the checking side (``server``) can read it without either importing the other.

Built from trusted inputs (the principal's request) plus every tool output the run was given.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any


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


__all__ = ["Observation", "RunContext"]
