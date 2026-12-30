"""Roles and agents: who holds which role in a run (mactp 0.2.0; design note `mactp-roles-agents-integrations.md`).

Four roles (spec §1): the **Principal** gives authority (signs mandates, answers asks); the **Accountable** party
answers for the run (issues or narrows mandates, resolves escalations, delegates, hands off, closes the run); the
**Responsible** party does the work (proposes calls, runs tools); the **Verifier** checks each call against the
mandate. Accountable is always present: an agent that names no role holds Accountable and Responsible together.

``AgentRef`` is one agent. ``RoleMap`` is the run's RACI / RAPID matrix: which agent holds which role, and which
Verifier checks them. An entry may be a bare reference or carry an implementation (``impl``): a framework's agent,
one of ours, or a Verifier service. Integrations build the ``RoleMap`` from the framework's own objects.

    roles = RoleMap(AgentRef("assistant"),
                    verifier=AgentRef("check", embodiment="service", model="anthropic:claude-haiku-5-5"))
    run = mactp.run(request, mandate="MANDATE.md", key=..., roles=roles)

The role interfaces (``Accountable``, ``Principal``, ``Verifier``) are Python protocols: anything with the
methods can play the role. ``Verifier`` is the ``Decider`` a ``Run`` talks to (today the in-process ``Engine``).
"""

from __future__ import annotations

import warnings
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

from .ask import AskAnswer, AskRequest
from .decider import Decider
from .mandate import Mandate

ROLES = {"A": "accountable", "R": "responsible"}
EMBODIMENTS = ("role", "agent", "service")


def _provider(model: str | None) -> str | None:
    return model.split(":", 1)[0] if model and ":" in model else None


@dataclass
class AgentRef:
    """One agent: ``roles`` is ``"AR"`` (default: Accountable and Responsible together), ``"A"`` or ``"R"``.
    ``embodiment``: ``role`` (a prompt or model call inside another agent's process), ``agent`` (its own loop) or
    ``service`` (remote). ``model``: ``provider:model``. ``impl``: an implementation of the role, if any."""

    agent_id: str
    roles: str = "AR"
    embodiment: str = "agent"
    model: str | None = None
    impl: Any = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not self.agent_id:
            raise ValueError("an agent needs an agent_id")
        if not self.roles or set(self.roles) - set(ROLES):
            raise ValueError("roles is 'AR', 'A' or 'R' (the Verifier is given separately)")
        if self.embodiment not in EMBODIMENTS:
            raise ValueError(f"embodiment must be one of {EMBODIMENTS}")

    @property
    def record_role(self) -> str:
        """``step.agent.role`` for this agent's records: ``accountable`` when it holds A (alone or with R)."""
        return "accountable" if "A" in self.roles else "responsible"

    @property
    def step_agent(self) -> dict[str, str]:
        return {"agent_id": self.agent_id, "role": self.record_role, "embodiment": self.embodiment}


class RoleMap:
    """The run's role matrix. Agents are given in order; the first that holds A is the Accountable party, and
    Responsible defaults to it. ``verifier`` is its own ``AgentRef`` (never one of the agents), so its id stays
    stable (``authorization.by.verifier_id``)."""

    def __init__(self, *agents: AgentRef, verifier: AgentRef | None = None):
        if not agents:
            raise ValueError("a RoleMap needs at least one agent")
        ids = [a.agent_id for a in agents]
        if len(set(ids)) != len(ids):
            raise ValueError("agent ids must be unique in a RoleMap")
        holders = [a for a in agents if "A" in a.roles]
        if not holders:
            raise ValueError("every run has an Accountable party: give one agent roles 'A' or 'AR'")
        self.agents = list(agents)
        self.accountable = holders[0]
        self.verifier = verifier
        if verifier is not None:
            if verifier.agent_id in ids:
                raise ValueError("the Verifier is its own AgentRef, not one of the run's agents")
            same = [a.agent_id for a in agents if _provider(a.model) and _provider(a.model) == _provider(verifier.model)]
            if same:
                warnings.warn(f"the Verifier uses the same provider as {same}; a different one is recommended", stacklevel=2)

    def agent(self, agent_id: str) -> AgentRef:
        for a in self.agents:
            if a.agent_id == agent_id:
                return a
        raise KeyError(agent_id)

    @property
    def responsible(self) -> AgentRef:
        """The agent that does the work: the first R-only agent, else the Accountable one (A&R combined)."""
        return next((a for a in self.agents if a.roles == "R"), self.accountable)

    @property
    def verifier_by(self) -> dict[str, str] | None:
        """``authorization.by`` for calls this Verifier decides."""
        if self.verifier is None:
            return None
        return {"verifier_id": self.verifier.agent_id, "embodiment": self.verifier.embodiment}

    def independence(self, agent: AgentRef | None = None) -> list[str]:
        """Why the Verifier is not independent of ``agent`` (spec §8.2 `verify`); empty when it is."""
        agent = agent or self.responsible
        v = self.verifier
        if v is None:
            return ["no Verifier is named"]
        why = []
        if v.embodiment == "role":
            why.append("it runs inside the agent's process")
        if v.agent_id in {a.agent_id for a in self.agents}:
            why.append("it is an agent of the run")
        if _provider(v.model) and _provider(v.model) == _provider(agent.model):
            why.append(f"its model is from the agent's provider ({_provider(v.model)})")
        return why

    def check_mandate(self, mandate: Mandate | None) -> None:
        """A mandate that names its Verifier must be checked by that one (spec §8.2)."""
        named = getattr(mandate, "verifier", None) if mandate is not None else None
        if isinstance(named, dict) and named.get("verifier_id"):
            have = self.verifier.agent_id if self.verifier else None
            if have != named["verifier_id"]:
                raise ValueError(f"the mandate names Verifier {named['verifier_id']!r}; this RoleMap has {have!r}")

    @classmethod
    def single(cls, agent_id: str = "assistant", *, model: str | None = None, verifier_id: str | None = None,
               verifier_embodiment: str = "role", verifier_model: str | None = None) -> "RoleMap":
        """One agent (A&R) and, optionally, its Verifier."""
        v = AgentRef(verifier_id, roles="A", embodiment=verifier_embodiment, model=verifier_model) if verifier_id else None
        return cls(AgentRef(agent_id, model=model), verifier=v)


# ---------- the role interfaces ----------

@runtime_checkable
class Principal(Protocol):
    """Answers asks (``AskResolver``). Signing is done with a ``Signer``."""

    def __call__(self, request: AskRequest) -> AskAnswer | None: ...


@runtime_checkable
class Accountable(Protocol):
    """Answers for the run: resolves escalations within its own mandate (``escalate=`` today). Issuing and
    narrowing mandates, delegation and handoff join this interface with level 3 (0.2.3)."""

    def __call__(self, request: AskRequest) -> AskAnswer | None: ...


Verifier = Decider  # the Verifier interface a Run talks to; `Engine` in-process, `Verifier.remote` later

__all__ = ["Accountable", "AgentRef", "EMBODIMENTS", "Principal", "RoleMap", "Verifier"]
