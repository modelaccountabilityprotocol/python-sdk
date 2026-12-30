"""The evidence for one step, independent of any record format version.

``evidence(...)`` gathers everything the engine knows about one proposed action: who asked, under which
mandate, what the gate and the Verifier decided, how the chain of accountability scores. It holds no
format decisions. A serializer in ``record.py`` turns it into a record of one ``map_version``
(``serialize(ev, version)``), so a new record format is a new serializer, not a change to the engine.

Decided Dec 6, 2026 (actai ``04-decisions``): one version-free evidence object, serializers by version.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import asdict, dataclass, is_dataclass
from typing import Any


def chain_confidence(justify_links: list[dict], mandate_authenticated: bool, tier: str) -> tuple[float, list[str]]:
    """Chain confidence = weakest critical link. Hard zeros name the links that are missing or untrusted."""
    zeros: list[str] = []
    if not mandate_authenticated:
        zeros.append("authenticate: mandate unsigned or signature invalid")
    for ln in justify_links:
        if ln.get("origin") in ("none", None):
            zeros.append(f"justify: '{ln.get('arg')}' has no chain (observation is not authority)")
    if not justify_links and tier != "read_only":
        zeros.append("justify: no links for a consequential action")
    return (0.0 if zeros else 1.0), zeros


@dataclass
class ActionEvidence:
    """One proposed action and how it was decided. Fields carry facts, not a wire format."""

    record_id: str
    ts: float
    run: dict[str, Any]
    principal: str
    mandate_ref: str | None
    mandate_authenticated: bool
    doer_model: str
    tool: str
    args: dict[str, Any]
    rationale: str
    tier: str
    links: list[dict[str, Any]]
    gate: dict[str, Any] | None  # the gate's decision as a dict (rule, reason, tier, links, ...)
    gate_decision: str | None  # allow | block | ask, as the gate stated it
    verdict: Any | None  # the Verifier's Verdict object (verification)
    validation: Any | None  # the Verifier's Verdict object (validation), when run
    executed: bool
    include_args: bool
    authenticate: dict[str, Any] | None  # signature info: level, signer, kid, delegated
    tool_call_id: str | None
    action_id: str
    agent_role: str
    trace: dict[str, str] | None
    confidence: float
    hard_zeros: list[str]
    # Set by the engine after the decision (Dec 1, 2026 vocabulary). None when built outside the engine.
    decision: str | None = None  # allow | block | ask | escalate, before any ask was resolved
    ask: dict[str, Any] | None = None  # how an ask or escalation was raised and resolved
    human_required: bool | None = None
    # Set by the engine for MAP 0.2 records (Dec 12, 2026). Version-free facts; the "0.2-draft" serializer
    # ignores them, so experiment records are unchanged.
    checks: list[dict[str, Any]] | None = None  # rule / text / model / validation checks, in order
    basis: str | None = None  # rule | text | model | validation
    resolution: dict[str, Any] | None = None  # how an ask or escalate was resolved
    run_id: str | None = None
    agent_id: str = "assistant"
    embodiment: str = "agent"
    verifier_by: dict[str, Any] | None = None  # authorization.by: {verifier_id, embodiment} (0.2, Dec 29)
    step_id: str | None = None
    issued_at: str | None = None  # RFC 3339 UTC
    critical: list[str] | None = None  # names of the critical arguments of this call
    user_request: str | None = None  # texts the authority links point into (for chunks and edges)
    mandate_text: str | None = None
    observations: list[dict[str, Any]] | None = None  # [{tool, label, text}] tool output seen so far
    link_sources: dict[str, int] | None = None  # arg -> index in ``observations`` its source link traced to
    enforcement_point: str = "in_process"
    retry_of: dict[str, Any] | None = None  # call ref of the call this one retries (§5.6)
    idempotency_key: str | None = None


def evidence(
    *,
    run: dict[str, Any],
    principal: str,
    mandate_ref: str | None,
    mandate_authenticated: bool,
    doer_model: str,
    tool: str,
    args: dict[str, Any],
    rationale: str,
    gate: Any,
    verdict: Any | None,
    executed: bool,
    include_args: bool = True,
    validation: Any | None = None,
    authenticate: dict[str, Any] | None = None,
    tool_call_id: str | None = None,
    action_id: str | None = None,
    agent_role: str = "responsible",
    trace: dict[str, str] | None = None,
) -> ActionEvidence:
    """Collect the evidence for one action. Ids and the timestamp are assigned here, once."""
    gate_d = asdict(gate) if is_dataclass(gate) else (gate or {})
    links = gate_d.get("links", []) if gate_d else []
    links = [asdict(x) if is_dataclass(x) else x for x in links]
    tier = gate_d.get("tier", "consequential") if gate_d else "consequential"
    conf, zeros = chain_confidence(links, mandate_authenticated, tier) if mandate_ref else (0.0, ["no mandate"])
    gate_decision = None
    if gate_d:
        gate_decision = (gate.decision if hasattr(gate, "decision")
                         else ("ask" if gate_d.get("ask") else "allow" if gate_d.get("allow") else "block"))
    record_id = str(uuid.uuid4())
    ts = time.time()
    return ActionEvidence(
        record_id=record_id,
        ts=ts,
        run=run,
        principal=principal,
        mandate_ref=mandate_ref,
        mandate_authenticated=mandate_authenticated,
        doer_model=doer_model,
        tool=tool,
        args=args,
        rationale=rationale,
        tier=tier,
        links=links,
        gate=gate_d or None,
        gate_decision=gate_decision,
        verdict=verdict,
        validation=validation,
        executed=executed,
        include_args=include_args,
        authenticate=authenticate,
        tool_call_id=tool_call_id,
        action_id=action_id or tool_call_id or f"a-{uuid.uuid4().hex[:12]}",
        agent_role=agent_role,
        trace=trace,
        confidence=conf,
        hard_zeros=zeros,
    )


__all__ = ["ActionEvidence", "chain_confidence", "evidence"]
