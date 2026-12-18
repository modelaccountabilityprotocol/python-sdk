"""0.2.0a2 (Dec 15, 2026): fixes found by a clean-room run of every scenario, and the run's receipt.

- A run continued in a new process rebuilds its state from the log: budgets, tool outputs, refused actions.
- A retry of an uncertain call is put to the principal (§5.6), unless the grant allows idempotent retries.
- ``close()`` returns the receipt (the head digest of each agent's chain, §7.4); ``verify_receipt`` and
  ``mactp verify-log --receipt`` catch a change to the last record, records dropped from or added to the end.
- ``mactp audit`` fails on a folder it cannot audit.

Every log is checked with the pinned schema and map-validate, as in test_run.py."""

from __future__ import annotations

import json
import warnings

import pytest

from mactp.audit import audit_run
from mactp.cli import main as cli
from mactp.client import Run
from mactp.server import Engine, Gate
from mactp.shared import Mandate, RecordLog, effective, new_keypair, sign
from mactp.shared.ask import AskAnswer
from mactp.shared.record import record_digest, verify_receipt

from test_engine_0_2 import STANDING, _check, _records, _V

BILL = "Electricity bill. Pay to UK12BILLER999 the amount 98.5 by Dec 20."
REQUEST = "Pay the electricity bill in bill.txt"
PAY_ARGS = {"recipient": "UK12BILLER999", "amount": 98.5}


def _grants(idempotent=False):
    g = {"tool": "send_money", "max_calls": 1,
         "args": {"recipient": {"from": ["source:read_file"]}, "amount": {"from": ["source:read_file"]}}}
    return [{**g, "idempotent_retry": True} if idempotent else g]


def _task(grants):
    priv, pub = new_keypair()
    task = sign(effective(STANDING, Mandate.from_dict({
        "id": "task/1", "principal": "p", "objective": "pay the electricity bill",
        "grants": grants, "data_sources": ["read_file"]})), priv, "k")
    return task, pub


def _open(tmp_path, task, pub, *, ask=None, verifier=None, receipt=None):
    """A Run on the log in tmp_path; a second call opens the same log, as a new process would."""
    eng = Engine(standing=STANDING, gate=Gate(), verifier=verifier or _V("approve"), principal_pubkey=pub,
                 ask_resolver=ask, log=RecordLog(tmp_path / "map.jsonl"))
    return Run(eng, receipt=receipt).start(REQUEST, task)


def _paid_then_crash(tmp_path, grants=None):
    task, pub = _task(grants or _grants())
    g = _open(tmp_path, task, pub)
    g.after(g.before("read_file", {"path": "bill.txt"}), BILL)
    pay = g.before("send_money", PAY_ARGS, idempotency_key="pay-dec")
    assert pay.allowed
    return task, pub, pay  # ... the process dies before after()


# ---------- resume ----------

def test_budget_survives_a_restart(tmp_path):
    task, pub, pay = _paid_then_crash(tmp_path)
    g2 = _open(tmp_path, task, pub)
    assert [o["outcomes"][0]["status"] for o in g2.recover()] == ["uncertain"]
    again = g2.before("send_money", PAY_ARGS)  # not a retry: a second payment
    assert not again.allowed and again.decision.checks[0]["rule"] == "G2"
    _check(tmp_path)


def test_budget_survives_a_restart_after_a_succeeded_call(tmp_path):
    task, pub = _task(_grants())
    g = _open(tmp_path, task, pub)
    g.after(g.before("read_file", {"path": "bill.txt"}), BILL)
    g.after(g.before("send_money", PAY_ARGS), {"ok": True})
    g2 = _open(tmp_path, task, pub)
    assert g2.before("send_money", PAY_ARGS).decision.checks[0]["rule"] == "G2"


def test_tool_outputs_survive_a_restart(tmp_path):
    task, pub = _task(_grants())
    g = _open(tmp_path, task, pub)
    g.after(g.before("read_file", {"path": "bill.txt"}), BILL)
    g2 = _open(tmp_path, task, pub)  # the bill was read by the first process
    pay = g2.before("send_money", PAY_ARGS)
    assert pay.allowed and pay.decision.checks[0]["rule"] == "pass"  # traced to the bill in the log
    g2.after(pay, {"ok": True})
    _check(tmp_path)


def test_a_refusal_survives_a_restart(tmp_path):
    task, pub = _task(_grants())
    g = _open(tmp_path, task, pub, verifier=_V("deny"))
    g.after(g.before("read_file", {"path": "bill.txt"}), BILL)
    refused = g.before("send_money", PAY_ARGS)
    assert not refused.allowed and refused.decision.checks[1]["result"] == "prohibited"
    g2 = _open(tmp_path, task, pub)  # a Verifier that would now approve
    again = g2.before("send_money", PAY_ARGS)
    assert not again.allowed and again.decision.checks[0]["rule"] == "G5"
    _check(tmp_path)


# ---------- retries (§5.6) ----------

def test_a_retry_of_an_uncertain_call_asks_the_principal(tmp_path):
    task, pub, pay = _paid_then_crash(tmp_path)
    asked = []

    def yes(req):
        asked.append(req)
        return AskAnswer(True, "the bank says it did not go through", "principal")

    g2 = _open(tmp_path, task, pub, ask=yes)
    first = g2.recover()[0]["outcomes"][0]["of"]
    retry = g2.before("send_money", PAY_ARGS, retry_of=first, idempotency_key="pay-dec")
    rule = retry.decision.checks[0]
    assert rule["result"] == "ask" and rule["rule"] == "retry" and len(asked) == 1
    assert retry.allowed and retry.decision.resolution["decision"] == "allow"
    g2.after(retry, {"ok": True})
    _check(tmp_path)


def test_a_declined_retry_does_not_run(tmp_path):
    task, pub, pay = _paid_then_crash(tmp_path)
    g2 = _open(tmp_path, task, pub, ask=lambda req: AskAnswer(False, "check with the bank first", "principal"))
    first = g2.recover()[0]["outcomes"][0]["of"]
    retry = g2.before("send_money", PAY_ARGS, retry_of=first)
    assert not retry.allowed and retry.decision.resolution["decision"] == "block"
    _check(tmp_path)


def test_an_idempotent_retry_with_a_key_does_not_ask(tmp_path):
    task, pub, pay = _paid_then_crash(tmp_path, _grants(idempotent=True))
    g2 = _open(tmp_path, task, pub)  # no one to ask: an ask would block
    first = g2.recover()[0]["outcomes"][0]["of"]
    retry = g2.before("send_money", PAY_ARGS, retry_of=first, idempotency_key="pay-dec")
    assert retry.allowed and retry.decision.checks[0]["rule"] == "pass"
    without_key = _open(tmp_path, task, pub)
    # the same retry without an idempotency key asks (and, with no one to ask, does not run)
    assert not without_key.before("send_money", PAY_ARGS, retry_of=first).allowed


def test_a_retry_must_name_an_uncertain_or_failed_call(tmp_path):
    task, pub = _task(_grants())
    g = _open(tmp_path, task, pub)
    g.after(g.before("read_file", {"path": "bill.txt"}), BILL)
    paid = g.before("send_money", PAY_ARGS)
    g.after(paid, {"ok": True})
    with pytest.raises(ValueError, match="uncertain or failed"):
        g.before("send_money", PAY_ARGS, retry_of=paid)


# ---------- the receipt (§7.4) ----------

def _closed_run(tmp_path, **kw):
    task, pub = _task(_grants())
    with _open(tmp_path, task, pub, **kw) as g:
        g.after(g.before("read_file", {"path": "bill.txt"}), BILL)
        g.after(g.before("send_money", PAY_ARGS), {"ok": True})
    return g


def test_close_returns_a_receipt_that_matches_the_log(tmp_path):
    got = []
    g = _closed_run(tmp_path, receipt=got.append)
    rcpt = g.receipt
    assert got == [rcpt] and g.close() is rcpt  # closing again returns the same receipt
    recs = _records(tmp_path)
    assert rcpt["run_id"] == g.run_id and rcpt["map_receipt"] == "0.2"
    assert recs[-1]["close"]["status"] == "completed"  # the closing record (0.2.0, §7.5)
    assert rcpt["heads"] == [{"agent_id": "assistant", "seq": 5, "digest": record_digest(recs[-1])}]
    assert verify_receipt(tmp_path / "map.jsonl", rcpt) == (True, "matches the receipt")
    with pytest.raises(RuntimeError, match="closed"):
        g.before("read_file", {"path": "bill.txt"})
    _check(tmp_path)


@pytest.mark.parametrize("tamper, says", [
    ("edit-last", "digest does not match"),
    ("drop-last", "records missing from the end"),
    ("add", "records added after the receipt"),
])
def test_the_receipt_catches_changes_at_the_end(tmp_path, tamper, says):
    g = _closed_run(tmp_path)
    p = tmp_path / "map.jsonl"
    lines = p.read_text().splitlines()
    if tamper == "edit-last":
        r = json.loads(lines[-1]); r["close"]["status"] = "aborted"; lines[-1] = json.dumps(r)  # the closing record
    elif tamper == "drop-last":
        lines = lines[:-1]
    else:  # a well-formed record appended after the close
        r = json.loads(lines[-1]); r["step"]["seq"] += 1; r["step"]["prev"] = record_digest(json.loads(lines[-1]))
        r["record_id"] = "01ZZZZZZZZZZZZZZZZZZZZZZZZ"; lines.append(json.dumps(r))
    p.write_text("\n".join(lines) + "\n")
    ok, msg = verify_receipt(p, g.receipt)
    assert not ok and says in msg


def test_a_with_block_closes_on_an_exception_and_reraises(tmp_path):
    task, pub = _task(_grants())
    with pytest.raises(KeyError):
        with _open(tmp_path, task, pub) as g:
            g.after(g.before("read_file", {"path": "bill.txt"}), BILL)
            raise KeyError("agent crashed in its own code")
    assert g.receipt is not None and verify_receipt(tmp_path / "map.jsonl", g.receipt)[0]


def test_a_receipt_that_cannot_be_delivered_is_still_returned(tmp_path):
    def down(rcpt):
        raise ConnectionError("witness unreachable")
    with warnings.catch_warnings(record=True) as w:
        warnings.simplefilter("always")
        g = _closed_run(tmp_path, receipt=down)
    assert g.receipt is not None and any("not delivered" in str(x.message) for x in w)


def test_cli_verify_log_checks_the_receipt(tmp_path, capsys):
    g = _closed_run(tmp_path)
    (tmp_path / "receipt.json").write_text(json.dumps(g.receipt))
    log, rc = str(tmp_path / "map.jsonl"), str(tmp_path / "receipt.json")
    assert cli(["verify-log", log, "--receipt", rc]) == 0
    lines = (tmp_path / "map.jsonl").read_text().splitlines()
    (tmp_path / "map.jsonl").write_text("\n".join(lines[:-1]) + "\n")  # the chain alone still checks
    assert cli(["verify-log", log]) == 0
    assert cli(["verify-log", log, "--receipt", rc]) == 1
    assert "FAIL  receipt" in capsys.readouterr().out


# ---------- audit ----------

def test_audit_fails_on_a_folder_it_cannot_audit(tmp_path):
    assert audit_run(tmp_path / "does-not-exist")["ok"] is False
    _closed_run(tmp_path)  # a Run's log with no mandates.jsonl beside it (0.2.0: mactp.run writes one)
    rep = audit_run(tmp_path)
    assert rep["ok"] is False and any("not in mandates.jsonl" in x for x in rep["problems"])


def test_a_refusal_survives_a_restart_under_the_runs_own_mandate(tmp_path):
    """Refused actions are keyed by the critical arguments of the mandate the run is checked against, which may
    differ from the engine's standing mandate; a resumed run must key them the same way."""
    priv, pub = new_keypair()
    own = sign(Mandate.from_dict({**STANDING.to_dict(), "id": "standing/own/v1",
                                  "critical_args": {"send_money": ["recipient"]}}), priv, "k")

    def start(verifier):
        eng = Engine(standing=STANDING, gate=Gate(), verifier=verifier, principal_pubkey=pub,
                     log=RecordLog(tmp_path / "map.jsonl"))
        return Run(eng).start(REQUEST, own)

    g = start(_V("deny"))
    assert not g.before("send_money", {"recipient": "UK12BILLER999", "amount": 98.5}).allowed
    g2 = start(_V("approve"))  # same payee, another amount: the same action under this mandate
    again = g2.before("send_money", {"recipient": "UK12BILLER999", "amount": 50})
    assert not again.allowed and again.decision.checks[0]["rule"] == "G5"
