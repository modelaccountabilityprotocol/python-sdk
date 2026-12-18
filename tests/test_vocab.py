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
    """0.2-draft records map to the MAP 0.2 OTel names (Dec 18, 2026): act_ai.authorization.*, check events."""
    attrs = attributes_for(_old())
    assert attrs["act_ai.authorization.decision"] == "block" and "act_ai.verifier.verdict" not in attrs
    assert attrs["act_ai.action.tier"] == "consequential" and attrs["gen_ai.tool.name"] == "send_money"
    assert attrs["act_ai.map.version"] == "0.2-draft" and "act_ai.model.mpid" not in attrs
    assert not any(k.startswith(("act_ai.gate.", "act_ai.verifier.")) for k in attrs)
    span, parent = _Span(), _Span()
    annotate_span(span, _old(), parent=parent)
    assert span.attrs == attrs and parent.events[0][0] == "act_ai.authorization.decision"
    checks = [e[1] for e in parent.events if e[0] == "act_ai.authorization.check"]
    assert {"act_ai.check.kind": "text", "act_ai.check.result": "prohibited"}.items() <= next(
        c for c in checks if c["act_ai.check.kind"] == "text").items()
    assert [e[0] for e in span.events] == ["gen_ai.evaluation.result"]
    assert span.events[0][1]["gen_ai.evaluation.name"] == "act_ai.check.text"
    ok = _Span()
    annotate_span(ok, _old(outcome="executed", verifier={"mode": "verify", "verdict": "approve"}), include_record=True)
    names = [e[0] for e in ok.events]
    assert "act_ai.authorization.decision" not in names and names[-2:] == ["act_ai.record", "gen_ai.evaluation.result"]
    assert all(k.startswith(("act_ai.", "gen_ai.")) for k in attrs)


def test_otel_attributes_for_0_2_records():
    """MAP 0.2 records: the call's authorization, its checks as events, outcomes, handoffs and the close."""
    rec = {"map_version": "0.2", "record_id": "01J0000000000000000000000A",
           "step": {"run_id": "r", "agent": {"agent_id": "triage", "role": "accountable"}, "seq": 1, "prev": None},
           "mandate_ref": "sha256:" + "1" * 64,
           "actions": [{"action_id": "h1", "kind": "handoff", "tool": "transfer_to_billing", "tier": "consequential",
                        "args_hash": "sha256:" + "2" * 64,
                        "handoff": {"agent_id": "billing", "mandate_ref": "sha256:" + "3" * 64, "roles": ["accountable"]},
                        "authorization": {"mandate_authenticated": True, "decision": "allow", "basis": "rule",
                                          "by": {"verifier_id": "v1"},
                                          "checks": [{"kind": "rule", "result": "allow", "rule": "pass"},
                                                     {"kind": "text", "result": "authorized", "model": "openai:gpt-4.1"}]}}]}
    a = attributes_for(rec)
    assert a["act_ai.authorization.decision"] == "allow" and a["act_ai.authorization.rule"] == "pass"
    assert a["act_ai.handoff.target"] == "billing" and a["act_ai.mandate.granted_ref"] == "sha256:" + "3" * 64
    assert a["act_ai.verifier.id"] == "v1" and a["act_ai.record.digest"].startswith("sha256:")
    span = _Span()
    annotate_span(span, rec, metrics=False)
    kinds = [e[1]["act_ai.check.kind"] for e in span.events if e[0] == "act_ai.authorization.check"]
    assert kinds == ["rule", "text"]
    assert [e[1]["gen_ai.evaluation.name"] for e in span.events if e[0] == "gen_ai.evaluation.result"] == ["act_ai.check.text"]
    out = {"map_version": "0.2", "record_id": "x", "step": rec["step"],
           "outcomes": [{"of": {"record_id": "01J0000000000000000000000A", "digest": "d", "action_id": "h1"}, "status": "uncertain"}]}
    assert attributes_for(out)["act_ai.action.outcome"] == "uncertain" and attributes_for(out)["act_ai.action.id"] == "h1"
    close = {"map_version": "0.2", "record_id": "y", "step": rec["step"], "close": {"status": "aborted"}}
    assert attributes_for(close)["act_ai.run.state"] == "aborted"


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
    assert not d.allow and span.attributes["act_ai.authorization.decision"] == "block"
    assert span.attributes["act_ai.authorization.rule"] == "G-AUTH" and span.attributes["gen_ai.tool.name"] == "send_money"
    assert [e.name for e in span.events][0] == "act_ai.authorization.decision"
    assert set(e.name for e in span.events) <= {"act_ai.authorization.decision", "act_ai.authorization.check"}
