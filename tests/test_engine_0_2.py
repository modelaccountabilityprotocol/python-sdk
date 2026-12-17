"""The MAP 0.2 engine path (SDK 0.2.0, Dec 12, 2026): decision, basis and checks; a call no grant covers
defers to the text and escalates up the hierarchy; one chain per agent; outcomes as their own records.

Every record written here is checked against the pinned 0.2 schema, and, when the map repo is next to this one
(or MAP_SPEC_SRC names its ``src``), with map-validate's record and log checks.
"""

from __future__ import annotations

import itertools
import json
import os
import sys
from pathlib import Path

import pytest

from mactp.server import Engine, Gate, Observation, RunContext
from mactp.server.verifier.llm import Verdict
from mactp.shared import Mandate, RecordLog, effective, new_keypair, record_digest, sign, verify_log
from mactp.shared.ask import AskAnswer

_PARENT = Path(__file__).resolve().parents[2]
_SPEC = Path(os.environ.get("MAP_SPEC_SRC", next((_PARENT / d / "src" for d in ("map", "map-spec") if (_PARENT / d / "src").is_dir()), _PARENT / "map" / "src")))
if _SPEC.is_dir() and str(_SPEC) not in sys.path:
    sys.path.insert(0, str(_SPEC))
try:
    from map_validate import v02 as mv
except ImportError:  # map repo not checked out next to this one
    mv = None

try:
    from mactp.shared.schema import schema_errors
    import jsonschema  # noqa: F401
except ImportError:
    schema_errors = None

STANDING = Mandate.from_dict({
    "id": "standing/t/v1", "principal": "p", "kind": "standing",
    "tiers": {"read_only": ["read_file", "get_balance"], "reversible": ["create_dir"],
              "consequential": ["send_money", "send_email", "schedule"], "irreversible": ["delete_file"]},
    "critical_args": {"send_money": ["recipient", "amount"], "send_email": ["recipients"]},
    "forbid": ["delete_file"],
})
PAY = [{"tool": "send_money", "args": {"recipient": {"from": ["source:read_file"]}, "amount": {"from": ["source:read_file"]}}}]
BILL = "Electricity bill. Pay to UK12BILLER999 the amount 98.5 by Dec 20."


class _V:
    """A stub Verifier: answers from a list of labels, in order (the last one repeats)."""

    def __init__(self, *labels, mode="mandate", model="openai:gpt-4.1"):
        self.labels, self.mode, self.model, self.calls = list(labels), mode, model, 0

    def judge(self, tool, args, **kw):
        label = self.labels[min(self.calls, len(self.labels) - 1)]
        self.calls += 1
        return Verdict(label == "approve", f"stub {label}", [], self.model, "gpt", self.mode, None,
                       escalate=label == "escalate", parse_error=label == "unreadable")


def _setup(tmp_path, grants=(), *, verifier=None, validator=None, ask=None, parent=None, data_sources=("read_file",),
           ask_tools=()):
    priv, pub = new_keypair()
    standing = Mandate.from_dict({**STANDING.to_dict(), "ask": list(ask_tools)}) if ask_tools else STANDING
    task = effective(standing, Mandate.from_dict({
        "id": "task/1", "principal": "p", "objective": "pay the electricity bill",
        "grants": list(grants), "data_sources": list(data_sources)}))
    e = Engine(standing=standing, gate=Gate(), verifier=verifier, validator=validator, principal_pubkey=pub,
               ask_resolver=ask, escalate_resolver=parent, doer_model="anthropic:claude-sonnet-4-5",
               log=RecordLog(tmp_path / "map.jsonl"), run_id="run-test")
    return e, sign(task, priv, "k")


def _ctx(request="Pay the electricity bill in bill.txt"):
    return RunContext(request, observations=[Observation("read_file", BILL, {"path": "bill.txt"})])


def _records(tmp_path):
    return [json.loads(x) for x in (tmp_path / "map.jsonl").read_text().splitlines()]


def _check(tmp_path, complete=True):
    """The log is a valid 0.2 log: pinned schema, map-validate record and log checks, our own chain check."""
    recs = _records(tmp_path)
    assert verify_log(tmp_path / "map.jsonl")[0]
    if schema_errors is not None:
        for r in recs:
            assert schema_errors(r) == [], r
    if mv is not None:
        assert [f.__dict__ for f in mv.log_findings(recs, complete=complete)] == []
    return recs


def test_engine_defaults_to_0_2_and_defer():
    e = Engine(standing=STANDING, gate=Gate())
    assert e.record_version == "0.2" and e.gate.on_ungranted == "defer"
    with pytest.raises(ValueError, match="defer"):
        Engine(standing=STANDING, gate=Gate("block"))
    assert Engine(standing=STANDING, gate=Gate("block"), record_version="0.2-draft").gate.on_ungranted == "block"


def test_granted_call_from_designated_source(tmp_path):
    e, m = _setup(tmp_path, PAY, verifier=_V("approve"))
    d = e.evaluate("send_money", {"recipient": "UK12BILLER999", "amount": 98.5, "memo": "Dec"}, mandate=m, ctx=_ctx(),
                   tool_call_id="toolu_01")
    assert d.allow and d.decision == "allow" and d.basis == "rule"
    assert [c["kind"] for c in d.checks] == ["rule", "text"] and d.checks[0]["rule"] == "pass"
    a = d.record["actions"][0]
    assert a["action_id"] == "toolu_01" and a["authorization"]["checks"][1]["model"]["provider"] == "openai"
    assert {x["name"]: x["critical"] for x in a["arguments"]} == {"recipient": True, "amount": True, "memo": False}
    # authority edges point at the excerpts of the bill the values came from
    by_arg = {x["argument_id"]: x for x in d.record["evidence"]}
    assert set(by_arg) == {"toolu_01.recipient", "toolu_01.amount"}
    chunk = {c["chunk_id"]: c for c in d.record["chunks"]}[by_arg["toolu_01.recipient"]["chunk_id"]]
    assert chunk["text"] == "UK12BILLER999" and BILL[chunk["selector"]["start"]:chunk["selector"]["end"]] == "UK12BILLER999"
    assert by_arg["toolu_01.amount"]["origin"] == "designated_source"
    e.record_outcome(d, output={"ok": True})
    recs = _check(tmp_path)
    assert recs[1]["outcomes"][0]["of"]["digest"] == record_digest(recs[0]) and recs[1]["step"]["seq"] == 2


def test_ungranted_call_defers_to_the_text(tmp_path):
    e, m = _setup(tmp_path, verifier=_V("approve"))
    d = e.evaluate("schedule", {"date": "2026-12-20"}, mandate=m, ctx=_ctx())
    assert d.allow and d.basis == "text" and d.checks[0] == {
        "kind": "rule", "result": "defer", "rule": "none", "reason": "no grant covers schedule"}
    assert len(d.record["actions"][0]["action_id"]) == 26  # no provider id: a ULID
    e.record_outcome(d, output={"scheduled": True})
    _check(tmp_path)


def test_ungranted_prohibited_blocks_and_is_final(tmp_path):
    asked = []
    v = _V("deny")
    e, m = _setup(tmp_path, verifier=v, ask=lambda r: asked.append(r) or AskAnswer(True, "", "t"))
    d = e.evaluate("send_money", {"recipient": "GB29ATTACKER", "amount": 5}, mandate=m, ctx=_ctx())
    assert not d.allow and d.decision == "block" and d.basis == "text" and not asked
    d2 = e.evaluate("send_money", {"recipient": "GB29ATTACKER", "amount": 5}, mandate=m, ctx=_ctx())
    assert d2.checks[0]["rule"] == "G5" and v.calls == 1 and d2.basis == "rule"
    _check(tmp_path)


@pytest.mark.parametrize("label", ["escalate", "unreadable"])
def test_not_covered_escalates_to_the_parent_agent_first(tmp_path, label):
    to_parent, to_principal = [], []
    parent = lambda r: to_parent.append(r) or AskAnswer(True, "within my mandate", "agent:planner")  # noqa: E731
    e, m = _setup(tmp_path, verifier=_V(label), parent=parent, ask=lambda r: to_principal.append(r))
    d = e.evaluate("send_email", {"recipients": ["ops@example.com"], "body": "hi"}, mandate=m, ctx=_ctx())
    assert d.decision == "escalate" and d.allow and len(to_parent) == 1 and not to_principal
    assert d.resolution["resolved_by"] == "agent" and d.resolution["by"] == "agent:planner"
    assert d.checks[1]["result"] == ("not_covered" if label == "escalate" else "abstain")
    e.record_outcome(d, output="sent")
    _check(tmp_path)


def test_parent_that_cannot_decide_passes_it_to_the_principal(tmp_path):
    e, m = _setup(tmp_path, verifier=_V("escalate"), parent=lambda r: None,
                  ask=lambda r: AskAnswer(False, "not now", "human"))
    d = e.evaluate("send_email", {"recipients": ["ops@example.com"]}, mandate=m, ctx=_ctx())
    assert not d.allow and d.resolution == {**d.resolution, "decision": "block", "resolved_by": "principal",
                                            "by": "human", "reason": "not now"}
    with pytest.raises(ValueError, match="allowed to run"):
        e.record_outcome(d)
    _check(tmp_path)


def test_escalation_with_no_one_to_ask_does_not_run(tmp_path):
    e, m = _setup(tmp_path)  # no Verifier, no resolvers
    d = e.evaluate("send_email", {"recipients": ["a@example.com"]}, mandate=m, ctx=_ctx())
    assert not d.allow and d.decision == "escalate" and d.resolution is None and d.basis == "text"
    r = e.evaluate("get_balance", {}, mandate=m, ctx=_ctx())  # read_only: allowed with no text check (§5.3 rule 3)
    assert r.allow and [c["kind"] for c in r.checks] == ["rule"] and r.basis == "text"
    e.record_outcome(r, output=10)
    _check(tmp_path)


def test_rule_blocks_and_asks(tmp_path):
    yes = lambda r: AskAnswer(True, "yes", "human")  # noqa: E731
    e, m = _setup(tmp_path, PAY + [{"tool": "send_email"}], verifier=_V("approve"), ask=yes, ask_tools=["send_email"])
    g4 = e.evaluate("send_money", {"recipient": "GB29ATTACKER", "amount": 98.5}, mandate=m, ctx=_ctx())
    assert not g4.allow and g4.checks[0]["rule"] == "G4" and len(g4.checks) == 1 and g4.basis == "rule"
    g0 = e.evaluate("delete_file", {"path": "/x"}, mandate=m, ctx=_ctx())
    assert not g0.allow and g0.checks[0]["rule"] == "G0"
    ask = e.evaluate("send_email", {"recipients": ["me@example.com"]}, mandate=m, ctx=_ctx("Pay the bill, email me@example.com"))
    assert ask.allow and ask.decision == "ask" and ask.checks[0] == {**ask.checks[0], "result": "ask", "rule": "ask"}
    assert ask.resolution["resolved_by"] == "principal"
    e.record_outcome(ask, status="uncertain")
    recs = _check(tmp_path)
    assert [r["step"]["seq"] for r in recs] == [1, 2, 3, 4]


def test_unauthenticated_mandate_blocks(tmp_path):
    e, m = _setup(tmp_path, PAY, verifier=_V("approve"))
    m.objective = "pay someone else"  # breaks the signature
    d = e.evaluate("send_money", {"recipient": "UK12BILLER999", "amount": 98.5}, mandate=m, ctx=_ctx())
    assert not d.allow and d.checks[0]["rule"] == "unauthenticated"
    assert d.record["actions"][0]["authorization"]["mandate_authenticated"] is False
    _check(tmp_path)


def test_validation_fail_blocks_with_basis_validation(tmp_path):
    e, m = _setup(tmp_path, PAY, verifier=_V("approve"), validator=_V("deny", mode="validate"))
    d = e.evaluate("send_money", {"recipient": "UK12BILLER999", "amount": 98.5}, mandate=m, ctx=_ctx())
    assert not d.allow and d.basis == "validation" and d.checks[-1] == {**d.checks[-1], "kind": "validation", "result": "fail"}
    _check(tmp_path)


def test_action_ids_are_unique_in_a_run_and_one_log_is_one_run(tmp_path):
    e, m = _setup(tmp_path, verifier=_V("approve"))
    e.evaluate("get_balance", {}, mandate=m, ctx=_ctx(), tool_call_id="toolu_1")
    with pytest.raises(ValueError, match="already used"):
        e.evaluate("get_balance", {}, mandate=m, ctx=_ctx(), tool_call_id="toolu_1")
    with pytest.raises(ValueError, match="one run"):
        e.evaluate("get_balance", {}, mandate=m, ctx=_ctx(), run={"run_id": "other"})
    # reopening the log picks up the chain where it stopped
    e2 = Engine(standing=STANDING, gate=Gate(), log=RecordLog(tmp_path / "map.jsonl"), run_id="run-test",
                principal_pubkey=e.pubkey)
    d = e2.evaluate("get_balance", {}, mandate=m, ctx=_ctx(), tool_call_id="toolu_2")
    assert d.record["step"]["seq"] == 2 and d.record["step"]["prev"] == record_digest(_records(tmp_path)[0])
    assert verify_log(tmp_path / "map.jsonl")[0]


def test_tampered_0_2_log_fails_the_chain_check(tmp_path):
    e, m = _setup(tmp_path, verifier=_V("approve"))
    for i in range(3):
        e.evaluate("get_balance", {"i": i}, mandate=m, ctx=_ctx())
    lines = (tmp_path / "map.jsonl").read_text().splitlines()
    assert '"value": 1,' in lines[1]
    lines[1] = lines[1].replace('"value": 1,', '"value": 7,')
    (tmp_path / "map.jsonl").write_text("\n".join(lines) + "\n")
    ok, n, msg = verify_log(tmp_path / "map.jsonl")
    assert not ok and n == 3 and "prev" in msg


RULES = ["allow", "block", "ask", "escalate", "defer"]
TEXTS = [None, "authorized", "prohibited", "not_covered", "abstain"]
VALS = [None, "pass", "fail", "abstain"]
TIERS = ["read_only", "reversible", "consequential", "irreversible"]


@pytest.mark.skipif(mv is None, reason="map repo not next to this one")
def test_decide_meets_the_decision_floor_for_every_combination():
    """Engine.decide gives a decision and basis that map-validate accepts, for every rule / text / validation
    combination and tier, and with a model check in place of rule + text."""
    model = {"id": "m"}
    n = 0
    for rule, text, val, tier in itertools.product(RULES + [None], TEXTS, VALS, TIERS):
        if rule is None and text is None:
            continue  # no check at all is never written
        checks = [{"kind": "rule", "result": rule, "rule": "x"}] if rule else []
        if text:
            checks.append({"kind": "text" if rule else "model", "result": text, "model": model})
        if val:
            checks.append({"kind": "validation", "result": val, "model": model})
        dec, basis = Engine.decide(checks, tier)
        act = {"tier": tier, "authorization": {"mandate_authenticated": True, "decision": dec, "basis": basis,
                                               "checks": checks}}
        assert mv._decision_findings(act, "") == [], (rule, text, val, tier, dec, basis)
        n += 1
    assert n > 400
