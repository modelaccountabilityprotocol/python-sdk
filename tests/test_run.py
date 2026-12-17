"""Run (SDK 0.2.0; named Guard until Dec 13): calls before they run, outcomes after, retries, recovery. Every log written here is
checked with the pinned schema and, when the map repo is next to this one, with map-validate's log checks
(``complete=True``: every allowed consequential call has an outcome)."""

from __future__ import annotations

import json

import pytest

import mactp
from mactp.client import Blocked, Run
from mactp.server import Engine, Gate
from mactp.shared import Mandate, RecordLog, effective, new_keypair, sign

from test_engine_0_2 import STANDING, _check, _records, _V

PAY = [{"tool": "send_money", "max_calls": 1,
        "args": {"recipient": {"from": ["source:read_file"]}, "amount": {"from": ["source:read_file"]}}}]
BILL = "Electricity bill. Pay to UK12BILLER999 the amount 98.5 by Dec 20."
REQUEST = "Pay the electricity bill in bill.txt"


def _run(tmp_path, grants=PAY, verifier=None):
    priv, pub = new_keypair()
    task = sign(effective(STANDING, Mandate.from_dict({
        "id": "task/1", "principal": "p", "objective": "pay the electricity bill",
        "grants": list(grants), "data_sources": ["read_file"]})), priv, "k")
    eng = Engine(standing=STANDING, gate=Gate(), verifier=verifier or _V("approve"), principal_pubkey=pub,
                 log=RecordLog(tmp_path / "map.jsonl"), doer_model="anthropic:claude-sonnet-4-5")
    return Run(eng).start(REQUEST, task), task, pub


def test_a_tool_loop_writes_calls_and_outcomes(tmp_path):
    g, _, _ = _run(tmp_path)
    read = g.before("read_file", {"path": "bill.txt"}, tool_call_id="toolu_1")
    assert read.allowed
    g.after(read, BILL)
    pay = g.before("send_money", {"recipient": "UK12BILLER999", "amount": 98.5}, tool_call_id="toolu_2")
    assert pay.allowed and pay.decision.checks[0]["rule"] == "pass"  # traced to the bill the Run was given
    out = g.after(pay, {"ok": True})
    assert out["outcomes"][0]["of"] == pay.ref and out["outcomes"][0]["status"] == "succeeded"
    recs = _check(tmp_path)
    assert [r["step"]["seq"] for r in recs] == [1, 2, 3, 4] and not g.open
    assert recs[1]["outcomes"][0]["output"]["media_type"] == "text/plain"


def test_blocked_calls_raise_and_have_no_outcome(tmp_path):
    g, _, _ = _run(tmp_path)
    with pytest.raises(Blocked) as e:
        g.call("send_money", lambda **a: "sent", {"recipient": "GB29ATTACKER", "amount": 5})
    assert "BLOCKED" in str(e.value) and e.value.call.decision.checks[0]["rule"] == "G4"
    with pytest.raises(ValueError, match="not allowed"):
        g.after(e.value.call, "x")
    _check(tmp_path)


def test_failure_then_retry_names_the_call_it_retries(tmp_path):
    g, _, _ = _run(tmp_path)
    g.after(g.before("read_file", {"path": "bill.txt"}), BILL)
    args = {"recipient": "UK12BILLER999", "amount": 98.5}
    with pytest.raises(ConnectionError):
        g.call("send_money", lambda **a: (_ for _ in ()).throw(ConnectionError("bank down")), args)
    failed = _records(tmp_path)[-1]["outcomes"][0]
    assert failed["status"] == "failed" and failed["output"]["error"] == {"type": "ConnectionError", "message": "bank down"}
    first = {"record_id": failed["of"]["record_id"], "digest": failed["of"]["digest"], "action_id": failed["of"]["action_id"]}
    retry = g.before("send_money", args, retry_of=first, idempotency_key="pay-dec")
    assert retry.allowed  # a failed call did not spend the budget of one
    assert retry.record["actions"][0]["retry_of"] == first and retry.record["actions"][0]["idempotency_key"] == "pay-dec"
    g.after(retry, {"ok": True})
    _check(tmp_path)


def test_uncertain_counts_against_the_budget(tmp_path):
    g, _, _ = _run(tmp_path)
    g.after(g.before("read_file", {"path": "bill.txt"}), BILL)
    args = {"recipient": "UK12BILLER999", "amount": 98.5}
    first = g.before("send_money", args)
    g.after(first, status="uncertain")
    again = g.before("send_money", args)  # not a retry: a second payment
    assert not again.allowed and again.decision.checks[0]["rule"] == "G2"
    retry = g.before("send_money", args, retry_of=first)
    assert not retry.allowed  # the budget holds for a retry too: reconcile, or ask, before paying twice
    _check(tmp_path)


def test_decorator_binds_positional_args_and_skip_writes_not_run(tmp_path):
    g, _, _ = _run(tmp_path)

    @g.tool
    def read_file(path, encoding="utf-8"):
        return BILL

    assert read_file("bill.txt") == BILL
    a = _records(tmp_path)[0]["actions"][0]
    assert {x["name"]: x["value"] for x in a["arguments"]} == {"path": "bill.txt", "encoding": "utf-8"}
    call = g.before("send_money", {"recipient": "UK12BILLER999", "amount": 98.5})
    g.skip(call)
    assert _records(tmp_path)[-1]["outcomes"][0]["status"] == "not_run"
    with pytest.raises(ValueError, match="already written"):
        g.after(call, "x")
    _check(tmp_path)


def test_recover_after_a_crash_writes_uncertain_in_a_new_process(tmp_path):
    g, task, pub = _run(tmp_path)
    g.after(g.before("read_file", {"path": "bill.txt"}), BILL)
    pay = g.before("send_money", {"recipient": "UK12BILLER999", "amount": 98.5})
    assert pay.allowed
    # ... the process dies here. A new one opens the same log and resumes the run.
    eng = Engine(standing=STANDING, gate=Gate(), verifier=_V("approve"), principal_pubkey=pub,
                 log=RecordLog(tmp_path / "map.jsonl"))
    g2 = Run(eng).start(REQUEST, task)
    assert eng.run_id == g.run_id
    written = g2.recover()
    assert len(written) == 1 and written[0]["outcomes"][0] == {**written[0]["outcomes"][0], "status": "uncertain",
                                                              "reported_by": "recovery", "of": pay.ref}
    assert g2.recover() == []  # nothing left open
    recs = _check(tmp_path)
    assert recs[-1]["step"]["seq"] == 4  # read, its outcome, the payment, the recovered outcome


def test_run_needs_a_0_2_decider_and_a_start():
    with pytest.raises(ValueError, match="0.2"):
        Run(Engine(standing=STANDING, record_version="0.2-draft"))
    with pytest.raises(RuntimeError, match="start"):
        Run(Engine(standing=STANDING)).before("read_file", {})


# ---------- mactp.run(...) and the decider interface (Dec 13, 2026) ----------

STANDING_MD = """---
id: standing/home/v1
principal: p
kind: standing
tiers:
  read_only: [read_file]
  consequential: [send_money]
critical_args:
  send_money: [recipient, amount]
---
"""


def test_mactp_run_wires_a_started_run(tmp_path):
    from mactp.shared import Signer

    (tmp_path / "MANDATE.md").write_text(STANDING_MD)
    signer = Signer.ephemeral()
    run = mactp.run(REQUEST, mandate=tmp_path / "MANDATE.md", key=signer, verifier=_V("approve"),
                    log=tmp_path / "map.jsonl", doer_model="anthropic:claude-sonnet-4-5")
    assert isinstance(run, mactp.Run) and run.ctx.user_request == REQUEST and run.mandate.signature is not None
    out = run.call("read_file", lambda path: BILL, {"path": "bill.txt"})
    assert out == BILL
    pay = run.before("send_money", {"recipient": "UK12BILLER999", "amount": 98.5})
    # a standing mandate grants nothing: the rules defer and the text check decides
    assert pay.allowed and pay.decision.checks[0]["result"] == "defer" and pay.decision.basis == "text"
    run.after(pay, {"ok": True})
    _check(tmp_path)


def test_mactp_run_refuses_what_cannot_be_authenticated(tmp_path):
    from mactp.shared import Signer

    (tmp_path / "MANDATE.md").write_text(STANDING_MD)
    with pytest.raises(ValueError, match="nothing authenticates"):
        mactp.run(REQUEST, mandate=tmp_path / "MANDATE.md")
    signed = mactp.run(REQUEST, mandate=tmp_path / "MANDATE.md", key=Signer.ephemeral()).mandate
    with pytest.raises(ValueError, match="does not verify"):
        mactp.run(REQUEST, mandate=signed, key=Signer.ephemeral())  # signed by someone else
    task = Mandate.from_dict({"id": "task/1", "principal": "p", "objective": "pay", "grants": PAY})
    with pytest.raises(ValueError, match="standing"):
        mactp.run(REQUEST, mandate=task, key=Signer.ephemeral())


def test_engine_is_a_decider_and_a_0_2_verifier_can_escalate():
    from mactp.llm import ModelSpec
    from mactp.server.verifier.llm import Verifier
    from mactp.shared import Decider

    v = Verifier(ModelSpec.parse("openai:gpt-4.1"))
    assert not v.escalate
    e = Engine(standing=STANDING, gate=Gate(), verifier=v)
    assert isinstance(e, Decider) and v.escalate  # 0.2: the text check can answer not_covered
    v2 = Verifier(ModelSpec.parse("openai:gpt-4.1"))
    Engine(standing=STANDING, gate=Gate("ask"), verifier=v2, record_version="0.2-draft")
    assert not v2.escalate  # the experiment path is left as configured
