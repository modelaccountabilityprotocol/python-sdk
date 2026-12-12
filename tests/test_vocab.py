"""Dec 1, 2026 vocabulary: record labels, the 0.1 upgrade, and the act_ai.* span attributes."""
from mactp.compat import upgrade_0_1
from mactp.otel import annotate_span, attributes_for
from mactp.server.verifier.llm import Verdict


def _verdict(mode, approve=False, escalate=False, parse_error=False):
    return Verdict(approve, "r", [], "m", "f", mode, None, escalate=escalate, parse_error=parse_error)


def test_verdict_labels_by_kind():
    assert _verdict("verify", approve=True).verdict == "authorized"
    assert _verdict("mandate").verdict == "prohibited"
    assert _verdict("mandate", escalate=True).verdict == "not_covered"
    assert _verdict("verify", parse_error=True).verdict == "abstain"
    assert _verdict("validate", approve=True).verdict == "pass" and _verdict("request").verdict == "fail"
    assert _verdict("mandate").verdict_as("validation") == "fail"  # a validator is always validation
    assert _verdict("mandate").label == "deny"  # legacy label kept


def _old(**kw):
    rec = {"map_version": "0.1", "profile": "MAP-Action", "record_id": "r1", "outcome": "blocked",
           "action": {"tool": "send_money", "tier": "consequential"}, "mandate_ref": "sha256:m",
           "chain": {"authenticate": {"mandate_signature_valid": True}, "confidence": 0.0},
           "gate": {"allow": True, "rule": "OK", "reason": "within mandate"},
           "verifier": {"model": "v", "family": "f", "mode": "mandate", "verdict": "deny", "reason": "no"},
           "record_hash": "sha256:h", "prev_hash": "sha256:genesis"}
    rec.update(kw)
    return rec


def test_upgrade_verifier_deny_is_flagged_legacy():
    old = _old()
    up = upgrade_0_1(old)
    assert old["map_version"] == "0.1" and "decision" not in old  # the original is not touched
    assert up["map_version"] == "0.2-draft" and up["upgraded_from"] == "0.1"
    assert up["gate"] == {"decision": "allow", "rule": "OK", "reason": "within mandate"}
    assert up["verifier"]["verdict"] == "prohibited" and up["verifier"]["kind"] == "verification"
    assert up["legacy_labels"] == {"verifier.verdict": "deny"} and up["decision"] == "block"
    assert up["record_hash"] == old["record_hash"]  # a view, not a new receipt


def test_upgrade_asks_and_escalations():
    gate_ask = _old(outcome="executed", gate={"allow": False, "rule": "G1", "reason": "'x' is not granted for this task; the principal decides"},
                    verifier=None, ask={"raised_by": "gate", "answered_by": "simulated:m", "approved": True})
    up = upgrade_0_1(gate_ask)
    assert up["gate"]["decision"] == "ask" and up["decision"] == "ask"
    assert up["ask"]["resolution"] == "allow" and up["ask"]["resolved_by"] == "principal"
    esc = _old(verifier={"mode": "mandate", "verdict": "escalate", "reason": "unclear"},
               ask={"raised_by": "verifier", "answered_by": None, "approved": False})
    up = upgrade_0_1(esc)
    assert up["decision"] == "escalate" and up["verifier"]["verdict"] == "not_covered"
    assert up["ask"]["resolution"] == "block" and up["ask"]["resolved_by"] is None
    unreadable = upgrade_0_1(_old(verifier={"mode": "verify", "verdict": "deny", "reason": "unparseable verdict (fail closed)"}))
    assert unreadable["verifier"]["verdict"] == "abstain" and "legacy_labels" not in unreadable


def test_upgrade_pre_nov23_ask_on_a_verifier_block():
    up = upgrade_0_1(_old(ask={"raised_by": "gate", "answered_by": None, "approved": False}))
    assert up["decision"] == "block" and "Nov 23" in up["legacy_labels"]["ask"]
    assert up["gate"]["decision"] == "ask"  # the gate itself did ask; the Verifier's deny came first


def test_upgrade_validation_and_passthrough():
    up = upgrade_0_1(_old(verifier={"mode": "request", "verdict": "approve"}, validator={"mode": "validate", "verdict": "deny"},
                          outcome="executed", gate=None))
    assert up["verifier"]["verdict"] == "pass" and up["verifier"]["kind"] == "validation"
    assert up["validator"]["verdict"] == "fail" and up["decision"] == "allow" and up["gate"] is None
    new = {"map_version": "0.2-draft", "decision": "allow"}
    assert upgrade_0_1(new) == new and upgrade_0_1(new) is not new


class _Span:
    def __init__(self):
        self.attrs, self.events = {}, []

    def set_attribute(self, k, v):
        self.attrs[k] = v

    def add_event(self, name, attrs):
        self.events.append((name, attrs))


def test_otel_attributes_and_block_event():
    attrs = attributes_for(_old())
    assert attrs["act_ai.gate.decision"] == "block" and attrs["act_ai.verifier.verdict"] == "prohibited"
    assert attrs["act_ai.action.tier"] == "consequential" and attrs["gen_ai.tool.name"] == "send_money"
    assert attrs["act_ai.map.version"] == "0.2-draft" and "act_ai.model.mpid" not in attrs
    span, parent = _Span(), _Span()
    annotate_span(span, _old(), parent=parent)
    assert span.attrs == attrs and parent.events[0][0] == "act_ai.gate.decision" and [e[0] for e in span.events] == ["gen_ai.evaluation.result"]
    ok = _Span()
    annotate_span(ok, _old(outcome="executed", verifier={"mode": "verify", "verdict": "approve"}), include_record=True)
    assert [e[0] for e in ok.events] == ["act_ai.record", "gen_ai.evaluation.result"]  # no decision event when allowed
    assert all(k.startswith(("act_ai.", "gen_ai.")) for k in attrs)


def test_engine_puts_attributes_on_the_current_span():
    import pytest
    sdk = pytest.importorskip("opentelemetry.sdk.trace")
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    from mactp.server.engine import Engine
    from mactp.server.gate import Gate, RunContext
    from mactp.shared.mandate import parse_mandate_md

    exporter = InMemorySpanExporter()
    provider = sdk.TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    tracer = provider.get_tracer("t")
    standing = parse_mandate_md("---\nprincipal: user\ntiers:\n  read_only: [read_file]\n---\n")
    eng = Engine(record_version="0.2-draft", standing=standing, gate=Gate(), otel=True)
    with tracer.start_as_current_span("execute_tool send_money"):
        d = eng.evaluate("send_money", {"recipient": "bob"}, mandate=None, ctx=RunContext("pay bob"))
    span = exporter.get_finished_spans()[0]
    assert not d.allow and span.attributes["act_ai.gate.decision"] == "block"
    assert span.attributes["act_ai.gate.rule"] == "G-AUTH" and span.attributes["gen_ai.tool.name"] == "send_money"
    assert [e.name for e in span.events] == ["act_ai.gate.decision"]
