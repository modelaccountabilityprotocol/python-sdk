"""Dec 30, 2026: signed approvals bound to one call (§5.3), pending asks answered later (``run.resume``), and the
check a tool's own service runs (§5.9, ``mactp.service``). Logs are checked with the pinned schema and
map-validate, as in test_run.py."""

from __future__ import annotations

import pytest

from mactp.client import Run
from mactp.server import Engine, Gate
from mactp.service import APPROVAL, ServiceCheck, approval_for_meta, call_for_meta, to_meta
from mactp.shared import Mandate, RecordLog, effective, new_keypair, sign
from mactp.shared.approval import approval_payload, in_minutes, payload_of, sign_approval, verify_approval
from mactp.shared.ask import PENDING, AskAnswer
from mactp.shared.record import utc_now
from mactp.shared.signing import Signer

from test_engine_0_2 import STANDING, _check, _V
from test_run_a2 import BILL, PAY_ARGS, REQUEST, _grants


def _keys():
    priv, pub = new_keypair()
    return Signer(priv, "did:web:principal.example", 1), priv, pub


def _task(priv, grants=None):
    return sign(effective(STANDING, Mandate.from_dict({
        "id": "task/1", "principal": "p", "objective": "pay the electricity bill",
        "grants": grants or _grants(), "data_sources": ["read_file"]})), priv, "k")


def _open(tmp_path, task, pub, ask):
    eng = Engine(standing=STANDING, gate=Gate(), verifier=_V("approve"), principal_pubkey=pub, ask_resolver=ask,
                 log=RecordLog(tmp_path / "map.jsonl"))
    return Run(eng).start(REQUEST, task)


def _to_retry(tmp_path, task, pub, ask):
    """A paid call whose outcome is uncertain, then its retry: the retry is put to the principal (§5.6)."""
    g = _open(tmp_path, task, pub, ask)
    g.after(g.before("read_file", {"path": "bill.txt"}), BILL)
    pay = g.before("send_money", PAY_ARGS)
    g.after(pay, status="uncertain")
    return g, g.before("send_money", PAY_ARGS, retry_of=pay.ref)


def _signed(signer, req, *, approved=True, expires=None, tamper=None):
    at = utc_now()
    exp = expires or in_minutes(10)
    p = approval_payload(run_id=req.run_id, action_id=req.action_id, tool=req.tool, args_hash=req.args_hash,
                         mandate_ref=req.mandate_ref, decision="allow" if approved else "block", at=at, expires=exp)
    if tamper:
        p.update(tamper)
    return AskAnswer(approved, "approved on my phone", "human", at=at, expires=exp, signature=sign_approval(p, signer))


# ---------- the payload and its signature ----------

def test_an_approval_signature_covers_exactly_the_call():
    signer, _, pub = _keys()
    p = approval_payload(run_id="R", action_id="A", tool="send_money", args_hash="sha256:" + "0" * 64,
                         mandate_ref="sha256:" + "1" * 64, decision="allow", at="2026-12-30T10:00:00Z",
                         expires="2026-12-30T10:10:00Z")
    sig = sign_approval(p, signer)
    assert verify_approval(p, sig, pub)
    for k, v in (("action_id", "B"), ("args_hash", "sha256:" + "2" * 64), ("decision", "block"), ("tool", "x")):
        assert not verify_approval({**p, k: v}, sig, pub)
    assert not verify_approval(p, sig, _keys()[2])
    with pytest.raises(ValueError, match="expires"):
        approval_payload(**{**p, "expires": None})


# ---------- the engine checks signed answers ----------

def test_a_signed_approval_is_recorded_and_checks_out(tmp_path):
    signer, priv, pub = _keys()
    task = _task(priv)
    asked = []
    g, retry = _to_retry(tmp_path, task, pub, lambda req: asked.append(req) or _signed(signer, req))
    assert retry.allowed
    req = asked[0]
    assert req.action_id == retry.action_id and req.mandate_ref == task.ref and req.args_hash.startswith("sha256:")
    res = retry.record["actions"][0]["authorization"]["resolution"]
    assert res["signature"]["format"] == "jws-detached" and res["expires"] > res["at"]
    assert verify_approval(payload_of(retry.record, retry.record["actions"][0]), res["signature"], pub)
    g.after(retry, {"ok": True})
    g.close()
    _check(tmp_path)


@pytest.mark.parametrize("why,kw", [
    ("does not verify", {"tamper": {"args_hash": "sha256:" + "9" * 64}}),
    ("expired", {"expires": "2026-01-01T00:00:00Z"}),
])
def test_a_bad_signed_approval_is_a_block(tmp_path, why, kw):
    signer, priv, pub = _keys()
    g, retry = _to_retry(tmp_path, _task(priv), pub, lambda req: _signed(signer, req, **kw))
    assert not retry.allowed
    res = retry.record["actions"][0]["authorization"]["resolution"]
    assert res["decision"] == "block" and why in res["reason"]
    _check(tmp_path)


def test_a_signature_from_another_key_is_a_block(tmp_path):
    _, priv, pub = _keys()
    other, _, _ = _keys()
    g, retry = _to_retry(tmp_path, _task(priv), pub, lambda req: _signed(other, req))
    assert not retry.allowed and "does not verify" in retry.decision.resolution["reason"]


# ---------- pending asks ----------

def test_a_pending_ask_writes_nothing_until_answered(tmp_path):
    signer, priv, pub = _keys()
    g, retry = _to_retry(tmp_path, _task(priv), pub, lambda req: PENDING)
    assert retry.pending and not retry.allowed and retry.record == {}
    n = len((tmp_path / "map.jsonl").read_text().splitlines())
    req = g.decider._pending[retry.action_id]["request"]
    done = g.resume(retry, _signed(signer, req))
    assert done.allowed and done.action_id == retry.action_id
    assert len((tmp_path / "map.jsonl").read_text().splitlines()) == n + 1
    assert done.record["actions"][0]["authorization"]["resolution"]["resolved_by"] == "principal"
    g.after(done, {"ok": True})
    with pytest.raises(ValueError, match="not waiting"):
        g.resume(done, _signed(signer, req))
    g.close()
    _check(tmp_path)


def test_a_pending_ask_declined_later_is_a_block(tmp_path):
    _, priv, pub = _keys()
    g, retry = _to_retry(tmp_path, _task(priv), pub, lambda req: PENDING)
    done = g.resume(retry, AskAnswer(False, "not this one", "human"))
    assert not done.allowed and done.record["actions"][0]["authorization"]["resolution"]["decision"] == "block"
    _check(tmp_path)


def test_a_stopped_run_blocks_a_pending_call(tmp_path):
    _, priv, pub = _keys()
    g, retry = _to_retry(tmp_path, _task(priv), pub, lambda req: PENDING)
    g.stop("principal cancelled")
    done = g.resume(retry, AskAnswer(True, "ok", "human"))
    assert not done.allowed and done.record["actions"][0]["authorization"]["checks"][0]["rule"] == "stopped"


# ---------- the service's own check (§5.9) ----------

def _service_setup(tmp_path):
    signer, priv, pub = _keys()
    task = _task(priv)
    g, retry = _to_retry(tmp_path, task, pub, lambda req: _signed(signer, req))
    check = ServiceCheck(mandate_keys=pub, principal_key=pub, approve_tiers={"irreversible", "consequential"})
    meta = to_meta(mandate=task, approval=approval_for_meta(retry.record), call=call_for_meta(retry.record),
                   provenance=[{"arg": "recipient", "origin": "source:read_file"}])
    return check, task, meta


def test_the_service_allows_a_call_with_its_signed_approval_once(tmp_path):
    check, task, meta = _service_setup(tmp_path)
    d = check("send_money", PAY_ARGS, meta=meta)
    assert d.allow and d.mandate_ref == task.ref and d.claims and d.check()["result"] == "allow"
    again = check("send_money", PAY_ARGS, meta=meta)
    assert not again.allow and "already used" in again.reason


def test_the_service_refuses_other_arguments_no_approval_or_no_mandate(tmp_path):
    check, task, meta = _service_setup(tmp_path)
    d = check("send_money", {**PAY_ARGS, "amount": 985.0}, meta=meta)
    assert not d.allow and d.rule == "approval" and "does not verify" in d.reason
    d = check("send_money", PAY_ARGS, meta={k: v for k, v in meta.items() if k != APPROVAL})
    assert not d.allow and "none came" in d.reason
    d = check("send_money", PAY_ARGS, meta={})
    assert not d.allow and d.rule == "unauthenticated"
    d = check("delete_account", {}, meta=meta)
    assert not d.allow and d.rule == "G1"


def test_the_service_accepts_a_mandate_it_already_holds_by_ref(tmp_path):
    check, task, meta = _service_setup(tmp_path)
    check("send_money", PAY_ARGS, meta=meta)  # holds the mandate now
    d = check("read_file", {"path": "bill.txt"}, meta=to_meta(mandate_ref=task.ref))
    assert d.rule in ("G0", "G1")  # authenticated by ref; read_file may or may not be granted
    assert check("read_file", {}, meta=to_meta(mandate_ref="sha256:" + "f" * 64)).rule == "unauthenticated"
