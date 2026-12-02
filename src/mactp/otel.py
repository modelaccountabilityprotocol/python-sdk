"""OpenTelemetry for MAP records: ``act_ai.*`` attributes on the action's span.

Attribute names and meanings: ``map-spec/otel/attributes.md`` (Dec 1, 2026). The span carries a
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
    attrs = {
        "act_ai.map.version": rec.get("map_version"),
        "act_ai.record.id": rec.get("record_id"),
        "act_ai.record.digest": rec.get("record_hash"),
        "act_ai.model.mpid": (rec.get("model") or {}).get("mpid"),
        "act_ai.mandate.ref": rec.get("mandate_ref"),
        "act_ai.mandate.authenticated": (chain.get("authenticate") or {}).get("mandate_signature_valid"),
        "act_ai.action.tier": action.get("tier"),
        "act_ai.gate.decision": rec.get("decision"),
        "act_ai.gate.rule": gate.get("rule"),
        "act_ai.gate.resolution": ask.get("resolution"),
        "act_ai.gate.resolved_by": ask.get("resolved_by"),
        "act_ai.verifier.verdict": ver.get("verdict") if ver.get("kind") == "verification" else None,
        "act_ai.verifier.model": ver.get("model") if ver.get("kind") == "verification" else None,
        "act_ai.chain.confidence": chain.get("confidence"),
        "gen_ai.tool.name": action.get("tool"),
    }
    return {k: v for k, v in attrs.items() if v is not None}


def annotate_span(span: Any, record: dict[str, Any], *, parent: Any = None, include_record: bool = False) -> None:
    """Set the attributes on ``span`` (any object with ``set_attribute`` / ``add_event``).

    A blocked, asked or escalated action also gets an ``act_ai.gate.decision`` event, on ``parent``
    if given (the action's own span may never start when the action is blocked), else on ``span``.
    ``include_record=True`` adds the opt-in ``act_ai.record`` event with the full record as its body:
    off by default, like GenAI message content.
    """
    attrs = attributes_for(record)
    for k, v in attrs.items():
        span.set_attribute(k, v)
    if attrs.get("act_ai.gate.decision") in NON_ALLOW:
        keys = ("act_ai.record.id", "act_ai.gate.decision", "act_ai.gate.rule", "act_ai.action.tier", "act_ai.mandate.ref")
        (parent or span).add_event("act_ai.gate.decision", {k: attrs[k] for k in keys if k in attrs})
    if include_record:
        span.add_event("act_ai.record", {
            "act_ai.record.id": attrs.get("act_ai.record.id", ""),
            "act_ai.map.version": attrs.get("act_ai.map.version", ""),
            "body": json.dumps(record, default=str),
        })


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


__all__ = ["annotate_span", "attributes_for", "baggage_with_record", "resolved_event"]
