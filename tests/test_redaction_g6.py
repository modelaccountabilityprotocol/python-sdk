"""Dec 30, 2026: the redaction policy for calls (spec §4.6) and blocking mandate features the SDK does not
support (spec §11.2, rule G6). Logs are checked with the pinned schema and map-validate."""

from __future__ import annotations

import json

import pytest

import mactp
from mactp.client import Run
from mactp.server import Engine, Gate
from mactp.shared import Mandate, RecordLog, effective, new_keypair, sign
from mactp.shared.record import h02
from mactp.shared.redaction import Redaction

from test_engine_0_2 import STANDING, _check, _V
from test_run_a2 import BILL, PAY_ARGS, REQUEST, _grants


def _task(grants=None, **extra):
    priv, pub = new_keypair()
    d = {"id": "task/1", "principal": "p", "objective": "pay the electricity bill",
         "grants": grants or _grants(), "data_sources": ["read_file"], **extra}
    return sign(effective(STANDING, Mandate.from_dict(d)), priv, "k"), pub


def _run(tmp_path, task, pub, *, redaction=None, standing=STANDING):
    eng = Engine(standing=standing, gate=Gate(), verifier=_V("approve"), principal_pubkey=pub,
                 log=RecordLog(tmp_path / "map.jsonl"), redaction=redaction)
    return Run(eng).start(REQUEST, task)


def _pay(tmp_path, **kw):
    task, pub = _task()
    g = _run(tmp_path, task, pub, **kw)
    g.after(g.before("read_file", {"path": "bill.txt"}), BILL)
    pay = g.before("send_money", PAY_ARGS, rationale="paying the bill I read")
    assert pay.allowed
    g.after(pay, {"ok": True})
    g.close()
    return pay.record


# ---------- redaction (§4.6) ----------

def test_by_default_nothing_is_left_out(tmp_path):
    rec = _pay(tmp_path)
    assert "redacted" not in rec and all("value" in a for a in rec["actions"][0]["arguments"])
    _check(tmp_path)


def test_a_named_argument_and_its_authority_text_stay_out(tmp_path):
    rec = _pay(tmp_path, redaction=Redaction(arguments={"recipient"}))
    args = {a["name"]: a for a in rec["actions"][0]["arguments"]}
    assert "value" not in args["recipient"] and args["recipient"]["value_hash"] == h02("UK12BILLER999")
    assert args["amount"]["value"] == 98.5
    assert rec["redacted"] is True and "/actions/0/arguments/0/value" in rec["omitted"]
    # nor in the excerpt chunk that is its authority (a rationale quoting it needs rationale_text)
    assert "UK12BILLER999" not in json.dumps(rec)
    assert all("content_hash" in c for c in rec.get("chunks") or [])
    _check(tmp_path)


def test_all_values_rationales_and_chunks_can_be_left_out(tmp_path):
    rec = _pay(tmp_path, redaction=Redaction(omit={"argument_values", "rationale_text", "chunk_text"}))
    a = rec["actions"][0]
    assert not any("value" in x for x in a["arguments"]) and "text" not in a["rationale"] and a["rationale"]["hash"]
    assert set(rec["omitted"]) >= {"/actions/0/arguments/*/value", "/actions/0/rationale/text"}
    _check(tmp_path)


def test_a_standing_mandate_only_tightens_the_policy(tmp_path):
    st = Mandate.from_dict({**STANDING.to_dict(include_signature=False), "record": {"omit": ["argument_values"]}})
    priv, pub = new_keypair()
    task = sign(effective(st, Mandate.from_dict({"id": "task/1", "principal": "p", "objective": "pay",
                                                  "grants": _grants(), "data_sources": ["read_file"]})), priv, "k")
    g = _run(tmp_path, task, pub, standing=st)
    g.after(g.before("read_file", {"path": "bill.txt"}), BILL)
    pay = g.before("send_money", PAY_ARGS)
    assert not any("value" in x for x in pay.record["actions"][0]["arguments"])
    g.after(pay, {"ok": True})
    _check(tmp_path, complete=False)
    with pytest.raises(ValueError, match="unknown redaction"):
        Redaction(omit={"everything"})


def test_the_recorder_lists_what_it_leaves_out(tmp_path):
    rec = mactp.Recorder(tmp_path / "map.jsonl", include_args=False)
    c = rec.call("send_email", {"to": "a@b.example", "body": "hi"}, tier="consequential")
    assert c.record["omitted"] == ["/actions/0/arguments/*/value"] and c.record["redacted"] is True
    rec.outcome(c, {"id": 1})
    r2 = mactp.Recorder(tmp_path / "b.jsonl", redaction=Redaction(arguments={"body"}, omit={"outcome_content"}))
    c2 = r2.call("send_email", {"to": "a@b.example", "body": "secret"})
    assert "secret" not in json.dumps(c2.record)
    out = r2.outcome(c2, {"id": 2})
    assert "content" not in out["outcomes"][0]["output"] and out["omitted"] == ["/outcomes/0/output/content"]
    rec.close()
    r2.close()


# ---------- unsupported mandate features (§11.2, G6) ----------

def test_an_unsupported_constraint_blocks_its_tool_with_g6(tmp_path):
    grants = [{"tool": "write_file", "args": {"path": {"path_glob": ["src/**"]}}}, *_grants()]
    task, pub = _task(grants)
    assert task.unsupported("write_file") == ["constraint.path_glob"] and task.unsupported("send_money") == []
    g = _run(tmp_path, task, pub)
    w = g.before("write_file", {"path": "src/a.py"})
    chk = w.decision.checks[0]
    assert not w.allowed and chk["rule"] == "G6" and "path_glob" in chk["reason"]
    g.after(g.before("read_file", {"path": "bill.txt"}), BILL)
    assert g.before("send_money", PAY_ARGS).allowed  # other tools are not affected
    _check(tmp_path, complete=False)


def test_a_requires_entry_blocks_every_call(tmp_path):
    task, pub = _task(requires=["delegation.level3"])
    g = _run(tmp_path, task, pub)
    r = g.before("read_file", {"path": "bill.txt"})
    assert not r.allowed and r.decision.checks[0]["rule"] == "G6" and "requires.delegation.level3" in r.decision.reason
    _check(tmp_path, complete=False)


def test_unmodelled_fields_are_kept_so_the_signature_still_checks():
    priv, pub = new_keypair()
    d = {"id": "t", "principal": "p", "objective": "x", "derived": {"method": "phrasing/v1", "text_digest": "sha256:" + "0" * 64},
         "grants": [{"tool": "send_money", "cites": [1], "args": {"amount": {"max": 5}}}]}
    m = sign(Mandate.from_dict(d), priv, "k")
    again = Mandate.from_dict(m.to_dict())
    assert again.ref == m.ref and again.to_dict()["derived"] == d["derived"]
    assert again.to_dict()["grants"][0]["cites"] == [1]
    assert mactp.shared.verify(again, pub) and again.unsupported("send_money") == []  # derived and cites are passive
