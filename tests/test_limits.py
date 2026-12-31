"""`limits` across calls (spec §8.2, §8.5; mactp 0.2.0, Dec 29): sums and distinct values, G2 when spent;
uncertain calls count, failed and skipped ones don't; a retry of an uncertain call counts once; a resumed run
rebuilds what was spent."""

from __future__ import annotations

from mactp.client import Run
from mactp.server import Engine, Gate
from mactp.shared import Mandate, RecordLog, effective, new_keypair, sign
from mactp.shared.mandate import limit_text

from test_engine_0_2 import STANDING, _check, _V
from test_run_a2 import REQUEST

SRC = "Pay UK11AAA 60 and UK22BBB 50 and UK33CCC 30."


def _task(limits, max_calls=5):
    priv, pub = new_keypair()
    g = {"tool": "send_money", "max_calls": max_calls,
         "args": {"recipient": {"from": ["source:read_file"]}, "amount": {"from": ["source:read_file"]}}}
    task = sign(effective(STANDING, Mandate.from_dict({
        "id": "task/limits", "principal": "p", "objective": "pay the bills", "grants": [g],
        "data_sources": ["read_file"], "limits": limits})), priv, "k")
    return task, pub


def _run(tmp_path, task, pub):
    eng = Engine(standing=STANDING, gate=Gate(), verifier=_V("approve"), principal_pubkey=pub,
                 log=RecordLog(tmp_path / "map.jsonl"))
    r = Run(eng).start(REQUEST, task)
    if not r._records():
        r.after(r.before("read_file", {"path": "bills.txt"}), SRC)
    return r


def _pay(r, who, amount, **kw):
    return r.before("send_money", {"recipient": who, "amount": amount}, **kw)


def test_sum_limit(tmp_path):
    task, pub = _task([{"tools": ["send_money"], "arg": "amount", "max": 100, "unit": "GBP"}])
    r = _run(tmp_path, task, pub)
    a = _pay(r, "UK11AAA", 60); assert a.allowed; r.after(a, {"ok": True})
    b = _pay(r, "UK22BBB", 50)
    assert not b.allowed and b.decision.checks[0]["rule"] == "G2" and "110" in b.decision.checks[0]["reason"]
    c = _pay(r, "UK33CCC", 30); assert c.allowed
    _check(tmp_path, complete=False)


def test_failed_calls_spend_nothing_uncertain_ones_do(tmp_path):
    task, pub = _task([{"tools": ["send_money"], "arg": "amount", "max": 100}])
    r = _run(tmp_path, task, pub)
    a = _pay(r, "UK11AAA", 60); r.after(a, error=RuntimeError("declined"))  # failed: nothing spent
    b = _pay(r, "UK11AAA", 60); assert b.allowed
    r.after(b, status="uncertain")                                           # may have gone through: counts
    assert not _pay(r, "UK22BBB", 50).allowed


def test_a_retry_of_an_uncertain_call_counts_once(tmp_path):
    task, pub = _task([{"tools": ["send_money"], "arg": "amount", "max": 100}])
    r = _run(tmp_path, task, pub)
    a = _pay(r, "UK11AAA", 60, idempotency_key="k1"); r.after(a, status="uncertain")
    again = _pay(r, "UK11AAA", 60, retry_of=a, idempotency_key="k1")
    assert again.decision.checks[0]["rule"] != "G2"  # the same attempt: 60, not 120


def test_distinct_limit_and_resume(tmp_path):
    task, pub = _task([{"tools": ["send_money"], "arg": "recipient", "max": 2, "unit": "distinct"}])
    r = _run(tmp_path, task, pub)
    for who in ("UK11AAA", "UK22BBB", "UK11AAA"):
        c = _pay(r, who, 1); assert c.allowed, who; r.after(c, {"ok": True})
    r2 = _run(tmp_path, task, pub)  # a new process on the same log
    c = _pay(r2, "UK33CCC", 1)
    assert not c.allowed and c.decision.checks[0]["rule"] == "G2" and "distinct" in c.decision.checks[0]["reason"]
    _check(tmp_path, complete=False)


def test_limit_text():
    assert limit_text({"tools": ["send_money"], "arg": "amount", "max": 1500, "unit": "EUR"}) == \
        "the total of `amount` across calls to send_money must not exceed 1500 EUR"
    assert limit_text("Total spend at most $1,500") == "Total spend at most $1,500"
