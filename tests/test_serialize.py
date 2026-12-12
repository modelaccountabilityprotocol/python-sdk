"""Evidence and serializers (Dec 6, 2026): the record is ``serialize(evidence(...), version)``."""

import itertools
import time
import uuid

import pytest

from mactp.server import Engine
from mactp.shared import (DRAFT_VERSION, MAP_VERSION, SERIALIZERS, ActionEvidence, Mandate, build_record, evidence,
                          serialize)

GATE = {"allow": False, "rule": "G4", "reason": "no chain", "tier": "consequential",
        "links": [{"arg": "recipient", "value": "X", "origin": "none"}]}
KW = dict(run={"task": "t1"}, principal="p", mandate_ref="sha256:m", mandate_authenticated=True,
          doer_model="m-1", tool="send_money", args={"recipient": "X"}, rationale="", gate=GATE,
          verdict=None, executed=False)


@pytest.fixture
def frozen(monkeypatch):
    c, t = itertools.count(1), itertools.count(1)
    monkeypatch.setattr(uuid, "uuid4", lambda: uuid.UUID(int=next(c)))
    monkeypatch.setattr(time, "time", lambda: 1_800_000_000.0 + next(t))


def test_default_version_is_0_2_draft():
    assert MAP_VERSION == "0.2" and DRAFT_VERSION == "0.2-draft" and {"0.2", "0.2-draft"} <= set(SERIALIZERS)


def test_build_record_is_serialize_of_evidence(frozen):
    a = build_record(**KW)
    ev = evidence(**KW)
    b = serialize(ev)
    # ids and time advance between the two calls; everything else is equal
    for r in (a, b):
        r.pop("record_id"), r.pop("ts"), r["action"].pop("action_id")
    assert a == b


def test_evidence_carries_facts_not_format(frozen):
    ev = evidence(**KW)
    assert isinstance(ev, ActionEvidence)
    assert ev.tier == "consequential" and ev.gate_decision == "block"
    assert ev.confidence == 0.0 and any("no chain" in z for z in ev.hard_zeros)
    assert not hasattr(ev, "map_version")


def test_engine_fields_come_last_in_order(frozen):
    ev = evidence(**KW)
    ev.decision, ev.ask, ev.human_required = "ask", {"resolution": "block"}, False
    rec = serialize(ev)
    assert list(rec)[-3:] == ["decision", "ask", "human_required"]
    ev2 = evidence(**KW)
    assert "decision" not in serialize(ev2)  # outside the engine nothing is added


def test_unknown_version_is_an_error():
    with pytest.raises(ValueError, match="no serializer"):
        serialize(evidence(**KW), "9.9")
    with pytest.raises(ValueError, match="no serializer"):
        Engine(standing=Mandate(id="s", principal="p", kind="standing"), record_version="9.9")


def test_engine_keeps_the_version():
    assert Engine(standing=Mandate(id="s", principal="p", kind="standing")).record_version == "0.2"  # Dec 12 default
    e = Engine(record_version="0.2-draft", standing=Mandate(id="s", principal="p", kind="standing"))
    assert e.record_version == "0.2-draft"
