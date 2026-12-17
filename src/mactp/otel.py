"""OpenTelemetry for MAP records: ``act_ai.*`` attributes on the action's span.

Attribute names and meanings: ``otel/attributes.md`` in the map repo (Dec 1, 2026). The span carries a
searchable summary; the signed record stays the receipt. Spans are sampled and can be dropped,
so nothing may be gated on telemetry.

Usage, with ``pip install 'mactp[otel]'``::

    from opentelemetry import trace
    from mactp.otel import annotate_span

    span = trace.get_current_span()          # e.g. the framework's execute_tool span
    annotate_span(span, decision.record)

``attributes_for`` needs no OpenTelemetry at all: it returns the attribute dict, so any exporter
(or a test) can use it. Records of map_version 0.1 are read through ``mactp.compat.upgrade_0_1``.
"""

from __future__ import annotations

import json
from typing import Any

from .compat import upgrade_0_1

NON_ALLOW = ("block", "ask", "escalate")
# gen_ai.provider.name values for the model-spec prefixes mactp uses (others pass through).
PROVIDER_NAMES = {"anthropic": "anthropic", "openai": "openai", "google": "gcp.gemini"}


def _provider(model: str | None) -> str | None:
    if not model or ":" not in model:
        return None
    p = model.split(":", 1)[0]
    return PROVIDER_NAMES.get(p, p)


def _links(zeros: list[str] | None) -> list[str] | None:
    """Hard zeros as link names only (``explain | justify | authenticate | record``); reasons stay in the record."""
    if not zeros:
        return None
    out = set()
    for z in zeros:
        head = z.split(":", 1)[0].strip()
        out.add(head if head in ("explain", "justify", "authenticate", "record") else "authenticate")
    return sorted(out)


def attributes_for(record: dict[str, Any]) -> dict[str, Any]:
    """The ``act_ai.*`` span attributes for one MAP-Action record (None values left out).

    ``gen_ai.tool.name`` is included as the join key with the GenAI conventions; model and response
    identity are the instrumentation's own ``gen_ai.*`` attributes and are not repeated here.
    ``act_ai.record.digest`` carries the record's chain hash (``record_hash``: SHA-256 over the
    record's JSON as written by ``RecordLog``; not yet the JCS digest the spec names).
    """
    rec = upgrade_0_1(record)
    gate = rec.get("gate") or {}
    ver = rec.get("verifier") or {}
    ask = rec.get("ask") or {}
    chain = rec.get("chain") or {}
    action = rec.get("action") or {}
    auth = chain.get("authenticate") or {}
    verifying = ver.get("kind") == "verification"
    attrs = {
        "act_ai.map.version": rec.get("map_version"),
        "act_ai.record.id": rec.get("record_id"),
        "act_ai.record.digest": rec.get("record_hash"),
        "act_ai.model.mpid": (rec.get("model") or {}).get("mpid"),
        "act_ai.mandate.ref": rec.get("mandate_ref"),
        "act_ai.mandate.authenticated": auth.get("mandate_signature_valid"),
        "act_ai.mandate.auth_level": auth.get("level"),
        "act_ai.action.id": action.get("action_id"),
        "act_ai.action.tier": action.get("tier"),
        "act_ai.action.args_digest": action.get("args_hash"),
        "act_ai.agent.role": (rec.get("agent") or {}).get("role"),
        "act_ai.gate.decision": rec.get("decision"),
        "act_ai.gate.rule": gate.get("rule"),
        "act_ai.gate.resolution": ask.get("resolution"),
        "act_ai.gate.resolved_by": ask.get("resolved_by"),
        "act_ai.verifier.verdict": ver.get("verdict") if verifying else None,
        "act_ai.verifier.model": ver.get("model") if verifying else None,
        "act_ai.verifier.provider.name": _provider(ver.get("model")) if verifying else None,
        "act_ai.chain.confidence": chain.get("confidence"),
        "act_ai.chain.hard_zeros": _links(chain.get("hard_zeros")),
        "gen_ai.tool.name": action.get("tool"),
        "gen_ai.tool.call.id": action.get("tool_call_id"),
    }
    return {k: v for k, v in attrs.items() if v is not None}


def annotate_span(span: Any, record: dict[str, Any], *, parent: Any = None, include_record: bool = False,
                  evaluations: bool = True, metrics: bool = True) -> None:
    """Set the attributes on ``span`` (any object with ``set_attribute`` / ``add_event``).

    A blocked, asked or escalated action also gets an ``act_ai.gate.decision`` event, on ``parent``
    if given (the action's own span may never start when the action is blocked), else on ``span``.
    ``include_record=True`` adds the opt-in ``act_ai.record`` event with the full record as its body:
    off by default, like GenAI message content.

    ``evaluations`` adds ``gen_ai.evaluation.result`` events for the verdicts (``evaluation_events``) and
    ``metrics`` counts the decision and verdict (``record_metrics``); both on by default (Dec 2, 2026).
    """
    attrs = attributes_for(record)
    for k, v in attrs.items():
        span.set_attribute(k, v)
    if attrs.get("act_ai.gate.decision") in NON_ALLOW:
        keys = ("act_ai.record.id", "act_ai.action.id", "act_ai.gate.decision", "act_ai.gate.rule",
                "act_ai.action.tier", "act_ai.mandate.ref")
        (parent or span).add_event("act_ai.gate.decision", {k: attrs[k] for k in keys if k in attrs})
    if include_record:
        span.add_event("act_ai.record", {
            "act_ai.record.id": attrs.get("act_ai.record.id", ""),
            "act_ai.map.version": attrs.get("act_ai.map.version", ""),
            "body": json.dumps(record, default=str),
        })
    if evaluations:
        evaluation_events(span, record)
    if metrics:
        record_metrics(record)


def evaluation_events(span: Any, record: dict[str, Any], *, include_reason: bool = False) -> None:
    """``gen_ai.evaluation.result`` events, so tools that show GenAI evaluations show MAP verdicts (R8, Dec 2, 2026).

    One event per check on the record: ``gen_ai.evaluation.name`` is ``act_ai.verifier`` for verification
    and ``act_ai.verifier.validation`` for validation, ``gen_ai.evaluation.score.label`` the verdict. A content
    record's ``support`` is emitted as ``act_ai.support`` with ``score.value``. The Verifier's reason can quote
    data, so ``gen_ai.evaluation.explanation`` is opt-in (``include_reason``).
    """
    rec = upgrade_0_1(record)
    rid = rec.get("record_id", "")
    for key in ("verifier", "validator"):
        v = rec.get(key) or {}
        if not v.get("verdict"):
            continue
        ev = {"gen_ai.evaluation.name": "act_ai.verifier" if v.get("kind") == "verification" else "act_ai.verifier.validation",
              "gen_ai.evaluation.score.label": v["verdict"], "act_ai.record.id": rid}
        if include_reason and v.get("reason"):
            ev["gen_ai.evaluation.explanation"] = str(v["reason"])[:500]
        span.add_event("gen_ai.evaluation.result", ev)
    support = (rec.get("metrics") or {}).get("support", rec.get("support"))
    if isinstance(support, (int, float)) and not isinstance(support, bool):
        span.add_event("gen_ai.evaluation.result", {"gen_ai.evaluation.name": "act_ai.support",
                                                    "gen_ai.evaluation.score.value": float(support),
                                                    "act_ai.record.id": rid})


_COUNTERS: dict[str, Any] = {}


def _counter(name: str, description: str):
    if name not in _COUNTERS:
        from opentelemetry import metrics  # optional dependency: pip install 'mactp[otel]'

        _COUNTERS[name] = metrics.get_meter("mactp").create_counter(name, unit="{action}", description=description)
    return _COUNTERS[name]


def record_metrics(record: dict[str, Any]) -> None:
    """Unsampled counters (R4, Dec 2, 2026): ``act_ai.gate.decisions`` {decision, tier, rule} and
    ``act_ai.verifier.verdicts`` {verdict, tier}. Spans can be dropped; counts can't hide an action.
    Does nothing without opentelemetry-api; never raises."""
    try:
        a = attributes_for(record)
        tier = a.get("act_ai.action.tier", "")
        if a.get("act_ai.gate.decision"):
            _counter("act_ai.gate.decisions", "MAP engine decisions per action").add(1, {
                "act_ai.gate.decision": a["act_ai.gate.decision"], "act_ai.action.tier": tier,
                "act_ai.gate.rule": a.get("act_ai.gate.rule") or ""})
        if a.get("act_ai.verifier.verdict"):
            _counter("act_ai.verifier.verdicts", "Verifier verdicts per action").add(1, {
                "act_ai.verifier.verdict": a["act_ai.verifier.verdict"], "act_ai.action.tier": tier})
    except Exception:  # noqa: BLE001
        pass


def resolved_event(span: Any, escalated_record_id: str, resolution: str, resolved_by: str) -> None:
    """Emit ``act_ai.gate.resolved``: who resolved an ask or escalation, and how."""
    span.add_event("act_ai.gate.resolved", {
        "act_ai.record.id": escalated_record_id,
        "act_ai.gate.resolution": resolution,
        "act_ai.gate.resolved_by": resolved_by,
    })


def baggage_with_record(record_id: str, context: Any = None) -> Any:
    """A context carrying W3C Baggage ``act_ai.record_id`` (a reference, never the payload). Needs opentelemetry-api."""
    from opentelemetry import baggage  # optional dependency: pip install 'mactp[otel]'

    return baggage.set_baggage("act_ai.record_id", record_id, context=context)


__all__ = ["annotate_span", "attributes_for", "baggage_with_record", "evaluation_events", "record_metrics",
           "resolved_event"]
