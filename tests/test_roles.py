"""Roles and agents (Dec 29, 2026): AgentRef, RoleMap, the Verifier written as authorization.by, the default role
`accountable`, and an independent Verifier where the mandate's `verify` asks for one (spec §8.2)."""

from __future__ import annotations

import warnings

import pytest

import mactp
from mactp.shared import Mandate, Signer
from mactp.shared.roles import AgentRef, RoleMap

from test_engine_0_2 import STANDING, _check, _records, _V
from test_run_a2 import BILL, PAY_ARGS, REQUEST

try:
    from map_validate import v02 as mv
except ImportError:
    mv = None


def test_rolemap_shapes_and_rules():
    one = RoleMap(AgentRef("assistant"))
    assert one.accountable.agent_id == "assistant" and one.responsible is one.accountable
    assert one.accountable.record_role == "accountable"
    many = RoleMap(AgentRef("planner"), AgentRef("search", roles="R"), verifier=AgentRef("check", embodiment="service"))
    assert many.accountable.agent_id == "planner" and many.responsible.agent_id == "search"
    assert many.verifier_by == {"verifier_id": "check", "embodiment": "service"}
    with pytest.raises(ValueError, match="Accountable"):
        RoleMap(AgentRef("doer", roles="R"))
    with pytest.raises(ValueError, match="its own AgentRef"):
        RoleMap(AgentRef("a"), verifier=AgentRef("a"))
    with pytest.raises(ValueError, match="unique"):
        RoleMap(AgentRef("a"), AgentRef("a", roles="R"))
    with warnings.catch_warnings(record=True) as w:
        warnings.simplefilter("always")
        RoleMap(AgentRef("a", model="openai:gpt-4.1"), verifier=AgentRef("v", model="openai:gpt-4.1-mini"))
    assert any("same provider" in str(x.message) for x in w)
    assert mactp.RoleMap is RoleMap and mactp.AgentRef is AgentRef


def _standing(**extra):
    return Mandate.from_dict({**STANDING.to_dict(include_signature=False), **extra})  # a fresh, unsigned copy


def _go(tmp_path, roles, standing=None, vmodel="openai:gpt-4.1"):
    return mactp.run(REQUEST, mandate=standing or _standing(), key=Signer.ephemeral(), verifier=_V("approve", model=vmodel),
                     log=tmp_path / "map.jsonl", roles=roles)


def test_run_writes_the_agent_and_its_verifier(tmp_path):
    roles = RoleMap(AgentRef("assistant", model="openai:gpt-4.1"),
                    verifier=AgentRef("check", embodiment="service", model="anthropic:claude-haiku-5-5"))
    with _go(tmp_path, roles) as run:
        run.call("read_file", lambda path: BILL, {"path": "bill.txt"})
    recs = _check(tmp_path)
    assert {r["step"]["agent"]["role"] for r in recs} == {"accountable"}
    assert recs[0]["actions"][0]["authorization"]["by"] == {"verifier_id": "check", "embodiment": "service"}
    assert recs[0]["model"]["provider"] == "openai"


def test_default_role_is_accountable(tmp_path):
    with _go(tmp_path, None) as run:
        run.call("read_file", lambda path: BILL, {"path": "bill.txt"})
    assert {r["step"]["agent"]["role"] for r in _records(tmp_path)} == {"accountable"}
    rec = mactp.Recorder(tmp_path / "other.jsonl")
    assert rec.agent["role"] == "accountable"


@pytest.mark.parametrize("verifier, blocked", [
    (AgentRef("check", embodiment="role", model="anthropic:claude-haiku-5-5"), True),     # inside the agent
    (AgentRef("check", embodiment="service", model="openai:gpt-4.1-mini"), True),        # same provider
    (AgentRef("check", embodiment="service", model="anthropic:claude-haiku-5-5"), False),  # independent
])
def test_verify_requires_an_independent_verifier(tmp_path, verifier, blocked):
    standing = _standing(verify={"consequential": "independent", "irreversible": "independent"})
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        roles = RoleMap(AgentRef("assistant", model="openai:gpt-4.1"), verifier=verifier)
    run = _go(tmp_path, roles, standing, vmodel=verifier.model)
    assert run.call("read_file", lambda path: BILL, {"path": "bill.txt"}) == BILL  # read_only: not listed
    pay = run.before("send_money", PAY_ARGS)
    assert (not pay.allowed and pay.decision.checks[0]["rule"] == "verifier") if blocked else pay.allowed
    if pay.allowed:
        run.after(pay, {"ok": True})
    run.close()
    recs = _check(tmp_path)
    if mv is not None:  # map-validate agrees: with the mandates, an allowed call here is independently verified
        m = run.mandate
        assert not [f for f in mv.log_findings(recs, [m.to_dict()]) if f.code == "MAP-VERIFIER"]


def test_verify_checks_the_model_that_actually_checks(tmp_path):
    """A RoleMap that declares an independent Verifier, but whose decider runs on the agent's provider, is not independent."""
    roles = RoleMap(AgentRef("assistant", model="openai:gpt-4.1"),
                    verifier=AgentRef("check", embodiment="service", model="anthropic:claude-haiku-5-5"))
    run = _go(tmp_path, roles, _standing(verify={"consequential": "independent"}), vmodel="openai:gpt-4.1-mini")
    c = run.before("send_money", PAY_ARGS)
    assert not c.allowed and "provider" in c.message


def test_verify_without_a_named_verifier_blocks(tmp_path):
    run = _go(tmp_path, None, _standing(verify={"consequential": "independent"}))
    c = run.before("send_money", PAY_ARGS)
    assert not c.allowed and c.decision.checks[0]["rule"] == "verifier" and "no Verifier is named" in c.message


def test_the_mandate_names_its_verifier(tmp_path):
    named = {"verifier": {"verifier_id": "bank-check", "embodiment": "service"}}
    with pytest.raises(ValueError, match="bank-check"):
        _go(tmp_path, RoleMap(AgentRef("assistant"), verifier=AgentRef("other", embodiment="service")), _standing(**named))
    ok = _go(tmp_path / "ok", RoleMap(AgentRef("assistant"), verifier=AgentRef("bank-check", embodiment="service")),
             _standing(**named))
    assert ok.mandate.verifier == {"verifier_id": "bank-check", "embodiment": "service"}
