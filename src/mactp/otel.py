"""OpenTelemetry for MAP records: ``act_ai.*`` attributes on the action's span.

Attribute names and meanings: ``otel/attributes.md`` in the map repo (Dec 1, 2026; renamed for MAP 0.2 on
Dec 18, 2026: ``act_ai.gate.*`` and ``act_ai.verifier.*`` are now ``act_ai.authorization.*`` and ``act_ai.check.*``;
the map repo's ``tools/rename_otel_attributes.py`` rewrites stored traces). The span carries a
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


def _checks_draft(rec: dict[str, Any]) -> list[dict[str, Any]]:
    """The checks of a 0.2-draft / 0.1 record, in 0.2 terms (for the act_ai.authorization.check events)."""
    out = []
    gate = rec.get("gate") or {}
    if gate.get("rule") or gate.get("decision"):
        out.append({"kind": "rule", "result": gate.get("decision") or rec.get("decision"), "rule": gate.get("rule")})
    for key, kind in (("verifier", None), ("validator", "validation")):
        v = rec.get(key) or {}
        if v.get("verdict"):
            k = kind or ("text" if v.get("kind") == "verification" else "validation")
            out.append({"kind": k, "result": v["verdict"], "model": v.get("model"), "reason": v.get("reason")})
    return out


def _action(rec: dict[str, Any], action_id: str | None) -> dict[str, Any]:
    acts = rec.get("actions") or []
    if action_id is not None:
        return next((a for a in acts if a.get("action_id") == action_id), {})
    return acts[0] if acts else {}


def _rule_of(checks: list[dict[str, Any]]) -> str | None:
    """The rule that decided: the rule check's code, or the rule a model check cites."""
    return next((c.get("rule") for c in checks if c.get("kind") == "rule" and c.get("rule")),
                next((c.get("rule") for c in checks if c.get("rule")), None))


def attributes_for(record: dict[str, Any], action_id: str | None = None) -> dict[str, Any]:
    """The ``act_ai.*`` span attributes for one MAP record (None values left out), in the MAP 0.2 names
    (``act_ai.authorization.*``; the checks are events, ``check_events``).

    For a 0.2 record with calls: the call ``action_id`` (default: the first). For an outcome record:
    ``act_ai.action.outcome`` of its first outcome. For a closing record: ``act_ai.run.state``. 0.2-draft and 0.1
    records (the experiments) are mapped to the same names. ``gen_ai.tool.name`` and ``gen_ai.tool.call.id`` are
    the join keys with the GenAI conventions.
    """
    if record.get("map_version") == "0.2":
        from .shared.record import record_digest

        a = _action(record, action_id)
        auth = a.get("authorization") or {}
        res = auth.get("resolution") or {}
        out0 = (record.get("outcomes") or [{}])[0]
        granted = (a.get("delegate") or a.get("handoff") or {}).get("mandate_ref")
        attrs = {
            "act_ai.map.version": "0.2",
            "act_ai.record.id": record.get("record_id"),
            "act_ai.record.digest": record_digest(record),
            "act_ai.model.mpid": (record.get("model") or {}).get("mpid"),
            "act_ai.mandate.ref": record.get("mandate_ref"),
            "act_ai.mandate.authenticated": auth.get("mandate_authenticated"),
            "act_ai.mandate.granted_ref": granted,
            "act_ai.action.id": a.get("action_id") or (out0.get("of") or {}).get("action_id"),
            "act_ai.action.tier": a.get("tier"),
            "act_ai.action.args_digest": a.get("args_hash"),
            "act_ai.action.outcome": out0.get("status"),
            "act_ai.agent.role": ((record.get("step") or {}).get("agent") or {}).get("role"),
            "act_ai.authorization.decision": auth.get("decision"),
            "act_ai.authorization.basis": auth.get("basis"),
            "act_ai.authorization.rule": _rule_of(auth.get("checks") or []),
            "act_ai.authorization.resolution": res.get("decision"),
            "act_ai.authorization.resolved_by": res.get("resolved_by"),
            "act_ai.verifier.id": (auth.get("by") or {}).get("verifier_id"),
            "act_ai.handoff.target": (a.get("handoff") or {}).get("agent_id"),
            "act_ai.chain.confidence": auth.get("confidence"),
            "act_ai.chain.hard_zeros": _links(auth.get("hard_zeros")),
            "act_ai.run.state": (record.get("close") or {}).get("status"),
            "gen_ai.tool.name": a.get("tool"),
            "gen_ai.tool.call.id": a.get("tool_call_id"),
        }
        return {k: v for k, v in attrs.items() if v is not None}
    rec = upgrade_0_1(record)
    gate = rec.get("gate") or {}
    ask = rec.get("ask") or {}
    chain = rec.get("chain") or {}
    action = rec.get("action") or {}
    auth = chain.get("authenticate") or {}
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
        "act_ai.authorization.decision": rec.get("decision"),
        "act_ai.authorization.rule": gate.get("rule"),
        "act_ai.authorization.resolution": ask.get("resolution"),
        "act_ai.authorization.resolved_by": ask.get("resolved_by"),
        "act_ai.chain.confidence": chain.get("confidence"),
        "act_ai.chain.hard_zeros": _links(chain.get("hard_zeros")),
        "gen_ai.tool.name": action.get("tool"),
        "gen_ai.tool.call.id": action.get("tool_call_id"),
    }
    return {k: v for k, v in attrs.items() if v is not None}


def check_events(record: dict[str, Any], action_id: str | None = None, *, include_reason: bool = False) -> list[dict[str, Any]]:
    """One ``act_ai.authorization.check`` event body per check behind the call's decision (§14).
    The reason can quote data, so it is opt-in (``include_reason``)."""
    if record.get("map_version") == "0.2":
        a = _action(record, action_id)
        checks = (a.get("authorization") or {}).get("checks") or []
        rid, aid = record.get("record_id"), a.get("action_id")
    else:
        rec = upgrade_0_1(record)
        checks, rid, aid = _checks_draft(rec), rec.get("record_id"), (rec.get("action") or {}).get("action_id")
    out = []
    for c in checks:
        ev = {"act_ai.record.id": rid, "act_ai.action.id": aid, "act_ai.check.kind": c.get("kind"),
              "act_ai.check.result": c.get("result"), "act_ai.check.rule": c.get("rule"),
              "act_ai.check.model": c.get("model"), "act_ai.check.provider.name": _provider(c.get("model"))}
        if include_reason and c.get("reason"):
            ev["act_ai.check.reason"] = str(c["reason"])[:500]
        out.append({k: v for k, v in ev.items() if v is not None})
    return out


def annotate_span(span: Any, record: dict[str, Any], *, parent: Any = None, include_record: bool = False,
                  evaluations: bool = True, metrics: bool = True, action_id: str | None = None,
                  include_reason: bool = False) -> None:
    """Set the attributes on ``span`` (any object with ``set_attribute`` / ``add_event``) and add one
    ``act_ai.authorization.check`` event per check.

    A blocked, asked or escalated call also gets an ``act_ai.authorization.decision`` event, on ``parent`` if
    given (the call's own span may never start when it is blocked), else on ``span``. ``include_record=True``
    adds the opt-in ``act_ai.record`` event with the full record as its body: off by default, like GenAI message
    content. ``evaluations`` adds ``gen_ai.evaluation.result`` events for the model and validation checks
    (``evaluation_events``) and ``metrics`` counts the decision and the checks (``record_metrics``).
    """
    attrs = attributes_for(record, action_id)
    for k, v in attrs.items():
        span.set_attribute(k, v)
    target = parent or span
    if attrs.get("act_ai.authorization.decision") in NON_ALLOW:
        keys = ("act_ai.record.id", "act_ai.action.id", "act_ai.authorization.decision", "act_ai.authorization.basis",
                "act_ai.authorization.rule", "act_ai.action.tier", "act_ai.mandate.ref")
        target.add_event("act_ai.authorization.decision", {k: attrs[k] for k in keys if k in attrs})
    for ev in check_events(record, action_id, include_reason=include_reason):
        (span if attrs.get("act_ai.authorization.decision") == "allow" else target).add_event("act_ai.authorization.check", ev)
    if include_record:
        span.add_event("act_ai.record", {
            "act_ai.record.id": attrs.get("act_ai.record.id", ""),
            "act_ai.map.version": attrs.get("act_ai.map.version", ""),
            "body": json.dumps(record, default=str),
        })
    if evaluations:
        evaluation_events(span, record, action_id=action_id, include_reason=include_reason)
    if metrics:
        record_metrics(record, action_id)


def evaluation_events(span: Any, record: dict[str, Any], *, include_reason: bool = False,
                      action_id: str | None = None) -> None:
    """``gen_ai.evaluation.result`` events, so tools that show GenAI evaluations show MAP's checks (Dec 2, 2026;
    names Dec 18). One event per text, model or validation check: ``gen_ai.evaluation.name`` is
    ``act_ai.check.text``, ``act_ai.check.model`` or ``act_ai.check.validation``, ``score.label`` the result. A
    content record's ``support`` is emitted as ``act_ai.support`` with ``score.value``. The reason can quote data,
    so ``gen_ai.evaluation.explanation`` is opt-in (``include_reason``)."""
    rid = record.get("record_id", "")
    for c in check_events(record, action_id, include_reason=True):
        if c.get("act_ai.check.kind") not in ("text", "model", "validation"):
            continue
        ev = {"gen_ai.evaluation.name": f"act_ai.check.{c['act_ai.check.kind']}",
              "gen_ai.evaluation.score.label": c.get("act_ai.check.result"), "act_ai.record.id": rid}
        if include_reason and c.get("act_ai.check.reason"):
            ev["gen_ai.evaluation.explanation"] = c["act_ai.check.reason"]
        span.add_event("gen_ai.evaluation.result", ev)
    rec = upgrade_0_1(record) if record.get("map_version") != "0.2" else record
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


def record_metrics(record: dict[str, Any], action_id: str | None = None) -> None:
    """Unsampled counters: ``act_ai.authorization.decisions`` {decision, basis, rule, tier} and
    ``act_ai.check.results`` {kind, result, tier}. Spans can be dropped; counts can't hide an action.
    Does nothing without opentelemetry-api; never raises."""
    try:
        a = attributes_for(record, action_id)
        tier = a.get("act_ai.action.tier", "")
        if a.get("act_ai.authorization.decision"):
            _counter("act_ai.authorization.decisions", "MAP decisions per call").add(1, {
                "act_ai.authorization.decision": a["act_ai.authorization.decision"],
                "act_ai.authorization.basis": a.get("act_ai.authorization.basis") or "",
                "act_ai.authorization.rule": a.get("act_ai.authorization.rule") or "", "act_ai.action.tier": tier})
        for c in check_events(record, action_id):
            _counter("act_ai.check.results", "Results of the checks behind MAP decisions").add(1, {
                "act_ai.check.kind": c.get("act_ai.check.kind") or "", "act_ai.check.result": c.get("act_ai.check.result") or "",
                "act_ai.action.tier": tier})
    except Exception:  # noqa: BLE001
        pass


def resolved_event(span: Any, escalated_record_id: str, resolution: str, resolved_by: str,
                   action_id: str | None = None) -> None:
    """Emit ``act_ai.authorization.resolved``: who resolved an ask or escalation, and how."""
    span.add_event("act_ai.authorization.resolved", {k: v for k, v in {
        "act_ai.record.id": escalated_record_id, "act_ai.action.id": action_id,
        "act_ai.authorization.resolution": resolution, "act_ai.authorization.resolved_by": resolved_by}.items()
        if v is not None})


def baggage_with_record(record_id: str, context: Any = None) -> Any:
    """A context carrying W3C Baggage ``act_ai.record_id`` (a reference, never the payload). Needs opentelemetry-api."""
    from opentelemetry import baggage  # optional dependency: pip install 'mactp[otel]'

    return baggage.set_baggage("act_ai.record_id", record_id, context=context)


__all__ = ["annotate_span", "attributes_for", "baggage_with_record", "check_events", "evaluation_events",
           "record_metrics", "resolved_event"]
