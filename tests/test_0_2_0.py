"""0.2.0 (Dec 18, 2026): the record-only profile (``mactp.Recorder``), the end of a run (closing record,
checkpoints, required delivery, log states), failing closed with a recorded block, ``run.stop``, and no argument
rewriting. Every log is checked with the pinned schema and map-validate, as in test_run.py."""

from __future__ import annotations

import json
import warnings

import pytest

import mactp
from mactp.cli import main as cli
from mactp.client import Run
from mactp.server import Engine, Gate
from mactp.shared import Mandate, RecordLog, effective, new_keypair, sign
from mactp.shared.record import log_state, record_digest, verify_checkpoint

from test_engine_0_2 import STANDING, _check, _records, _V
from test_run_a2 import BILL, PAY_ARGS, REQUEST, _grants, _task


def _run(tmp_path, task, pub, *, verifier=None, checkpoint=None, standing=STANDING):
    eng = Engine(standing=standing, gate=Gate(), verifier=verifier or _V("approve"), principal_pubkey=pub,
                 log=RecordLog(tmp_path / "map.jsonl"))
    return Run(eng, checkpoint=checkpoint).start(REQUEST, task)


# ---------- record-only ----------

def test_recorder_writes_a_valid_record_only_log(tmp_path):
    got = []
    with mactp.Recorder(tmp_path / "map.jsonl", agent_id="assistant", model="openai:gpt-4.1", receipt=got.append) as rec:
        c = rec.call("search_docs", {"query": "Q4 travel policy"}, tool_call_id="call_1")
        rec.outcome(c, "Travel policy, rev. 7")
        e = rec.call("send_email", {"to": "team@example.com"}, tool_call_id="call_2", tier="consequential",
                     server={"protocol": "mcp", "name": "mail", "url": "https://mcp.example.com/mail"})
        rec.outcome(e, {"message_id": "M-77"})
    recs = _check(tmp_path)
    assert not any(r.get("mandate_ref") or r.get("policy_ref") for r in recs)
    assert all("authorization" not in a for r in recs for a in r.get("actions") or [])
    assert recs[-1]["close"] == {"status": "completed", "closed_by": "executor", "records": 5, "heads": []}
    assert got == [rec.receipt] and log_state(tmp_path / "map.jsonl", rec.receipt)["state"] == "complete"


def test_recorder_records_an_external_policys_decisions(tmp_path):
    pref = {"engine": "cedar", "id": "acme-agent-policies", "version": "2026-12-01", "digest": "sha256:" + "a" * 64}
    rec = mactp.Recorder(tmp_path / "map.jsonl", policy_ref=pref)
    ok = rec.call("read_file", {"path": "plan.md"}, decision="allow", rule="permit-read", tier="read_only")
    rec.outcome(ok, "Plan: ship Friday.")
    no = rec.call("send_email", {"to": "x@elsewhere.example"}, decision="block", rule="forbid-external-email")
    assert not no.allowed
    with pytest.raises(ValueError, match="not allowed"):
        rec.outcome(no, {"sent": True})
    rec.close()
    recs = _check(tmp_path)
    assert recs[0]["policy_ref"] == pref and "mandate_ref" not in recs[0]
    assert recs[2]["actions"][0]["authorization"]["checks"][0]["rule"] == "forbid-external-email"


def test_recorder_needs_a_policy_to_record_a_decision_and_keeps_one_profile(tmp_path):
    with pytest.raises(ValueError, match="policy_ref"):
        mactp.Recorder(tmp_path / "a.jsonl").call("t", {}, decision="allow")
    task, pub = _task(_grants())
    g = _run(tmp_path, task, pub)
    g.after(g.before("read_file", {"path": "bill.txt"}), BILL)
    with pytest.raises(ValueError, match="accountable profile"):
        mactp.Recorder(tmp_path / "map.jsonl")


def test_recorder_continues_a_run_and_refuses_after_the_close(tmp_path):
    rec = mactp.Recorder(tmp_path / "map.jsonl")
    rec.outcome(rec.call("t", {"a": 1}, tool_call_id="c1"), "ok")
    rec2 = mactp.Recorder(tmp_path / "map.jsonl")  # a new process on the same log
    assert rec2.run_id == rec.run_id
    with pytest.raises(ValueError, match="already used"):
        rec2.call("t", {"a": 1}, tool_call_id="c1")
    rec2.close()
    with pytest.raises(ValueError, match="closed"):
        mactp.Recorder(tmp_path / "map.jsonl")
    _check(tmp_path)


def test_recorder_several_agents_close_with_heads(tmp_path):
    rec = mactp.Recorder(tmp_path / "map.jsonl", agent_id="orchestrator")
    rec.outcome(rec.call("plan", {}), "ok")
    sub = {"agent_id": "researcher", "role": "responsible", "embodiment": "agent"}
    rec.outcome(rec.call("search", {"q": "x"}, agent=sub), "found")
    rec.close()
    recs = _records(tmp_path)
    assert recs[-1]["step"]["agent"]["agent_id"] == "orchestrator"
    assert recs[-1]["close"]["heads"] == [{"agent_id": "researcher", "seq": 2, "digest": record_digest(recs[3])}]
    assert log_state(tmp_path / "map.jsonl")["state"] == "complete"


# ---------- the end of a run ----------

def test_with_block_closes_aborted_with_the_error(tmp_path):
    task, pub = _task(_grants())
    with pytest.raises(KeyError):
        with _run(tmp_path, task, pub) as g:
            g.after(g.before("read_file", {"path": "bill.txt"}), BILL)
            raise KeyError("agent crashed")
    close = _check(tmp_path)[-1]["close"]
    assert close["status"] == "aborted" and close["error"]["type"] == "KeyError"


def test_recover_can_close_the_run(tmp_path):
    task, pub = _task(_grants())
    g = _run(tmp_path, task, pub)
    g.after(g.before("read_file", {"path": "bill.txt"}), BILL)
    assert g.before("send_money", PAY_ARGS).allowed  # ... and the process dies
    g2 = _run(tmp_path, task, pub)
    assert [r["outcomes"][0]["status"] for r in g2.recover(close=True)] == ["uncertain"]
    recs = _check(tmp_path)
    assert recs[-1]["close"]["status"] == "recovered" and recs[-1]["close"]["closed_by"] == "recovery"
    assert g2.receipt is not None
    with pytest.raises(RuntimeError, match="closed"):
        g2.before("read_file", {"path": "bill.txt"})
    with pytest.raises(ValueError, match="closed"):  # the log itself refuses a record after the close
        RecordLog(tmp_path / "map.jsonl").append({**recs[0], "record_id": "01ZZZZZZZZZZZZZZZZZZZZZZZZ"})


def test_log_states_and_checkpoints(tmp_path):
    task, pub = _task(_grants())
    cps = []
    g = _run(tmp_path, task, pub, checkpoint=cps.append)
    g.after(g.before("read_file", {"path": "bill.txt"}), BILL)
    assert cps == []  # read_only: no checkpoint
    g.after(g.before("send_money", PAY_ARGS), {"ok": True})
    assert len(cps) == 1 and cps[0]["heads"][0]["seq"] == 3  # handed out once the call was written, before it ran
    log = tmp_path / "map.jsonl"
    st = log_state(log, cps[0])
    assert st["state"] == "open" and st["anchored"] == {"assistant": 3}
    assert verify_checkpoint(log, cps[0])[0]
    g.close()
    assert len(cps) == 2  # the receipt at the close goes to the checkpoint sink when there is no receipt=
    assert log_state(log, cps[1])["state"] == "complete"
    assert log_state(log, cps[0])["state"] == "complete"  # an earlier checkpoint still anchors its prefix
    lines = log.read_text().splitlines()
    r = json.loads(lines[2]); r["actions"][0]["arguments"][0]["value"] = "UK99ATTACKER"; lines[2] = json.dumps(r)
    log.write_text("\n".join(lines) + "\n")
    assert log_state(log, cps[0])["state"] == "broken"


def test_cli_reports_the_log_state(tmp_path, capsys):
    task, pub = _task(_grants())
    g = _run(tmp_path, task, pub)
    g.after(g.before("read_file", {"path": "bill.txt"}), BILL)
    log = str(tmp_path / "map.jsonl")
    assert cli(["verify-log", log]) == 0 and "log open" in capsys.readouterr().out
    g.close()
    assert cli(["verify-log", log]) == 0 and "log complete" in capsys.readouterr().out


def test_required_checkpoint_blocks_severe_calls_while_undelivered(tmp_path):
    standing = Mandate.from_dict({**STANDING.to_dict(), "record": {"checkpoint": "required"}})
    priv, pub = new_keypair()
    task = sign(effective(standing, Mandate.from_dict({
        "id": "task/1", "principal": "p", "objective": "pay the electricity bill",
        "grants": _grants() + [{"tool": "send_email", "max_calls": 2}], "data_sources": ["read_file"]})), priv, "k")
    assert task.checkpoint_required
    up = {"ok": False}

    def sink(cp):
        if not up["ok"]:
            raise ConnectionError("witness unreachable")

    g = _run(tmp_path, task, pub, checkpoint=sink, standing=standing)
    g.after(g.before("read_file", {"path": "bill.txt"}), BILL)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        pay = g.before("send_money", PAY_ARGS)  # allowed; its checkpoint fails
        assert pay.allowed and g.checkpoint_pending
        g.after(pay, {"ok": True})
        mail = g.before("send_email", {"recipients": ["p@example.com"], "body": "paid"})
    assert not mail.allowed and mail.decision.checks[0]["rule"] == "unavailable"
    assert g.before("read_file", {"path": "bill.txt"}).allowed  # read_only calls are not held up
    up["ok"] = True
    assert g.before("send_email", {"recipients": ["p@example.com"], "body": "paid"}).decision.checks[0]["rule"] != "unavailable"
    _check(tmp_path, complete=False)


# ---------- failing closed, stopping, no rewriting ----------

class _Down:
    mode, model = "mandate", "openai:gpt-4.1"
    escalate = True

    def judge(self, *a, **kw):
        raise TimeoutError("verifier did not answer")


def test_a_decider_that_fails_blocks_the_call_and_records_it(tmp_path):
    priv, pub = new_keypair()
    task = sign(effective(STANDING, Mandate.from_dict({"id": "task/1", "principal": "p", "objective": "x"})), priv, "k")
    g = _run(tmp_path, task, pub, verifier=_Down())
    c = g.before("send_email", {"recipients": ["a@example.com"], "body": "hi"})  # no grant: defers to the text check
    assert not c.allowed and c.decision.checks == [
        {"kind": "rule", "result": "block", "rule": "unavailable",
         "reason": "the decider failed: TimeoutError: verifier did not answer"}]
    with pytest.raises(mactp.Blocked):
        g.call("send_email", lambda **kw: pytest.fail("must not run"), {"recipients": ["a@example.com"], "body": "x"})
    _check(tmp_path)


def test_stop_blocks_every_later_call(tmp_path):
    task, pub = _task(_grants())
    g = _run(tmp_path, task, pub)
    g.after(g.before("read_file", {"path": "bill.txt"}), BILL)
    g.stop("operator pressed stop")
    c = g.before("send_money", PAY_ARGS)
    assert not c.allowed and c.decision.checks[0]["rule"] == "stopped" and "operator pressed stop" in c.message
    assert not g.before("read_file", {"path": "bill.txt"}).allowed
    _check(tmp_path)


def test_the_arguments_that_run_are_the_arguments_recorded(tmp_path):
    """§5.3: nothing that decides changes the arguments. What run.call passes to the tool is what the record
    names, and the caller's dict is not touched."""
    task, pub = _task(_grants())
    g = _run(tmp_path, task, pub)
    g.after(g.before("read_file", {"path": "bill.txt"}), BILL)
    args = dict(PAY_ARGS)
    seen = {}
    g.call("send_money", lambda **kw: seen.update(kw) or {"ok": True}, args)
    assert args == PAY_ARGS and seen == PAY_ARGS
    rec = _records(tmp_path)[2]
    a = rec["actions"][0]
    assert {x["name"]: x["value"] for x in a["arguments"]} == PAY_ARGS
    from mactp.shared.record import h02
    assert a["args_hash"] == h02(PAY_ARGS)


def test_mactp_run_saves_what_an_audit_needs(tmp_path):
    from mactp.audit import audit_run
    from mactp.shared import Signer
    from test_run import STANDING_MD

    (tmp_path / "MANDATE.md").write_text(STANDING_MD)
    run_dir = tmp_path / "runs" / "today"
    with mactp.run(REQUEST, mandate=tmp_path / "MANDATE.md", key=Signer.ephemeral(), verifier=_V("approve"),
                   log=run_dir / "map.jsonl") as run:
        run.call("read_file", lambda path: BILL, {"path": "bill.txt"})
    assert (run_dir / "mandates.jsonl").exists() and (run_dir / "keys.json").exists()
    rep = audit_run(run_dir)
    assert rep["ok"] is True, rep
    assert rep["records"]["state"] == "complete" and rep["mandates"]["signature_ok"] == 1


def test_large_outputs_are_left_out_with_their_digest(tmp_path):
    rec = mactp.Recorder(tmp_path / "map.jsonl", max_inline=100)
    c = rec.call("fetch", {"url": "https://example.com"})
    big = "x" * 500
    o = rec.outcome(c, big)
    assert "content" not in o["outcomes"][0]["output"] and o["outcomes"][0]["output"]["digest"].startswith("sha256:")
    assert o["redacted"] is True and o["omitted"] == ["/outcomes/0/output/content"]
    small = rec.outcome(rec.call("fetch", {"url": "https://example.org"}), "ok")
    assert small["outcomes"][0]["output"]["content"] == "ok" and "omitted" not in small
    rec.close()
    _check(tmp_path)


def test_a_standing_mandate_can_keep_outputs_out_of_the_log(tmp_path):
    standing = Mandate.from_dict({**STANDING.to_dict(), "record": {"omit": ["outcome_content"]}})
    priv, pub = new_keypair()
    task = sign(effective(standing, Mandate.from_dict({"id": "task/1", "principal": "p", "objective": "x",
                                                        "data_sources": ["read_file"]})), priv, "k")
    g = _run(tmp_path, task, pub, standing=standing)
    o = g.after(g.before("read_file", {"path": "bill.txt"}), BILL)
    assert "content" not in o["outcomes"][0]["output"] and o["omitted"] == ["/outcomes/0/output/content"]
    _check(tmp_path, complete=False)
