import copy
import json
import os
import sys
from pathlib import Path

import pytest

from mactp.integrations.content_telemetry.view import record_digest
from mactp.integrations.content_telemetry.view import (CITATION_TYPE, ViewOptions, build_view, ct_uuid, derive_measurements,
                               iri_to_uri, record_ref, redact, verify_citation)
from mactp.integrations.content_telemetry.cli import load_events, main as spur_main

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests" / "fixtures" / "content_telemetry"  # copied from map-spec fixtures/0.1 (Dec 8, 2026)
EVENTS = load_events(str(FIX / "session.jsonl"))
RECORD = json.loads((FIX / "sentence-level.json").read_text("utf-8"))


def validate(doc, kind=None):
    """map-validate is optional here; tests that need it skip without it."""
    mv = pytest.importorskip("map_validate")
    return mv.validate(doc, kind)
OPTS = ViewOptions(agent_id="agent.example.com", record_base_url="https://records.example.com/r/")


def _ct_repo() -> Path | None:
    for p in (os.environ.get("CT_REPO"), ROOT.parent.parent / "telemetry", ROOT.parent / "telemetry"):
        if p and (Path(p) / "telemetry-session.json").exists():
            return Path(p)
    return None


def ct_violations(doc: dict) -> list[str]:
    """CT 1.0 schema + application-layer findings, using the CT repo's own runner."""
    repo = _ct_repo()
    if repo is None:
        pytest.skip("set CT_REPO to a SPUR-Coalition/telemetry checkout to run CT conformance checks")
    sys.path.insert(0, str(repo / "tests"))
    import validate as ct  # the CT conformance runner
    _, _, _, validator, _, _ = ct.load_schema(repo / "telemetry-session.json")
    return [e.message for e in validator.iter_errors(doc)] + ct.check_application_layer(doc)


def test_derived_measurements_are_valid_events():
    cited = [e for e in EVENTS if e["type"] == "content_cited"]
    ms = derive_measurements(RECORD, record_ref(RECORD, OPTS.record_base_url), cited)
    assert {m["type"] for m in ms} == {"output_scored", "content_attributed", "content_contested",
                                       "citation_verified"}
    mv = pytest.importorskip("map_validate")  # optional: check the derived events against map-validate
    assert mv.validate_stream(EVENTS + ms) == []
    shares = sum(m["data"]["share"] for m in ms if m["type"] == "content_attributed")
    assert shares <= 1 + 1e-3


# --- stance x usage -> citation_type ------------------------------------------------

def test_citation_type_table_covers_usage_enum():
    usages = {"quote", "paraphrase", "translation", "reference", "rebuttal"}  # MAP usage enum (0.1 §3.3, 0.2 §4.3)
    assert set(k for k in CITATION_TYPE if k) == usages
    assert set(CITATION_TYPE.values()) == {"direct_quote", "paraphrase", "reference", "contradiction",
                                           "unclassified"}


def _cited(eid):
    return next(e for e in EVENTS if e["event_id"] == eid)


@pytest.mark.parametrize("eid,verdict", [("evt_cited_0001", "consistent"),
                                         ("evt_cited_0002", "usage_mismatch"),
                                         ("evt_cited_0003", "refuted")])
def test_citation_verdicts(eid, verdict):
    assert verify_citation(RECORD, _cited(eid))["verdict"] == verdict


def test_rebuttal_of_refuting_source_is_consistent():
    c = copy.deepcopy(_cited("evt_cited_0003"))
    c["data"]["usage"] = "rebuttal"
    assert verify_citation(RECORD, c)["verdict"] == "consistent"


def test_citation_with_no_edges():
    c = copy.deepcopy(_cited("evt_cited_0001"))
    c["event_id"] = "evt_other"
    c["data"]["chunk_id"] = "ch4"
    c["data"]["excerpt_hash"] = RECORD["segments"][1]["excerpt_hash"]
    assert verify_citation(RECORD, c)["verdict"] == "no_evidence"


# --- the SPUR view ------------------------------------------------------------------

def test_view_matches_golden():
    view = build_view(EVENTS, [RECORD], OPTS)
    vdir = FIX / "view-golden"
    [sess] = view.sessions
    assert sess == json.loads((vdir / "ct" / f"session-{sess['session_id']}.json").read_text("utf-8"))
    assert view.findings() == json.loads((vdir / "findings.json").read_text("utf-8"))


def test_view_is_ct_conformant():
    [sess] = build_view(EVENTS, [RECORD], OPTS).sessions
    assert ct_violations(sess) == []


def test_view_never_projects_measurements():
    cited = [e for e in EVENTS if e["type"] == "content_cited"]
    ms = derive_measurements(RECORD, record_ref(RECORD, OPTS.record_base_url), cited)
    view = build_view(EVENTS + ms, [RECORD], OPTS)
    ct_types = {e["type"] for s in view.sessions for e in s["events"]}
    assert ct_types <= {"content_retrieved", "content_grounded", "content_cited", "content_presented",
                        "content_engaged", "turn_started", "turn_completed"}
    assert len(view.report["not_projected"]) == len(ms)


def test_view_maps_and_skips():
    view = build_view(EVENTS, [RECORD], OPTS)
    evs = view.sessions[0]["events"]
    grounded = [e for e in evs if e["type"] == "content_grounded"]
    assert len(grounded) == 4                       # the user-tier upload is not reported
    assert all(e["data"]["evidence"][0]["digest"] == record_digest(RECORD) for e in grounded)
    cited = {e["id"]: e for e in evs if e["type"] == "content_cited"}
    assert [c["data"]["citation_type"] for c in cited.values()] == ["paraphrase", "direct_quote", "paraphrase"]
    presented = [e for e in evs if e["type"] == "content_presented"]
    assert all(p["citation_id"] in cited for p in presented)
    assert all("%C3%BC" in e["content_url"] for e in evs if "gewinn" in e.get("content_url", ""))
    done = next(e for e in evs if e["type"] == "turn_completed")
    assert done["turn"]["model_id"] == RECORD["model"]["id"]


def test_minimal_privacy_redacts_turns_and_records():
    events = copy.deepcopy(EVENTS)
    for e in events:
        if "turn" in e:
            e["turn"]["privacy_level"] = "minimal"
    view = build_view(events, [RECORD], OPTS)
    served = view.records[RECORD["record_id"]]
    assert served == redact(RECORD)
    evs = view.sessions[0]["events"]
    for e in evs:
        if "turn" in e:
            assert not {"query_text", "response_text", "model_id", "query_intent", "response_mode"} & set(e["turn"])
        for entry in e.get("data", {}).get("evidence", []):
            assert entry["digest"] == record_digest(served)
    assert validate(served) == []
    assert ct_violations(view.sessions[0]) == []


def test_unknown_privacy_defaults_to_redacted():
    no_turns = [e for e in EVENTS if "turn" not in e]
    rec = copy.deepcopy(RECORD)
    rec.pop("bindings")
    view = build_view(no_turns, [rec], OPTS)
    assert view.records[rec["record_id"]]["redacted"] is True


def test_records_only_with_assert_ingestion():
    view = build_view([], [RECORD], ViewOptions(assert_ingestion=True, agent_id="a"))
    [sess] = view.sessions
    assert [e["type"] for e in sess["events"]] == ["content_grounded"] * len(RECORD["chunks"])
    assert sess["conformance_level"] == "grounding"
    assert ct_violations(sess) == []


def test_records_only_without_assertion_emits_nothing():
    assert build_view([], [RECORD], OPTS).sessions == []


def test_ct_id_overrides_keep_joins():
    events = copy.deepcopy(EVENTS)
    fixed = "11111111-2222-4333-8444-555555555555"
    next(e for e in events if e["event_id"] == "evt_cited_0001")["bindings"] = {"ct": {"event_id": fixed}}
    rec = copy.deepcopy(RECORD)
    rec["bindings"]["ct"]["session_id"] = "99999999-2222-4333-8444-555555555555"
    [sess] = build_view(events, [rec], OPTS).sessions
    assert sess["session_id"] == rec["bindings"]["ct"]["session_id"]
    cited = next(e for e in sess["events"] if e["type"] == "content_cited")
    presented = next(e for e in sess["events"] if e["type"] == "content_presented")
    assert cited["id"] == presented["citation_id"] == fixed
    assert validate(rec) == []
    assert ct_violations(sess) == []


def test_ids_and_urls():
    u = "0B6F6C3E-2D0F-4B8A-9A52-5F1B2C3D4E5F"
    assert ct_uuid(u) == u.lower()
    assert ct_uuid("evt_1") == ct_uuid("evt_1") != ct_uuid("evt_2")
    assert iri_to_uri("https://münchen.example/straße?q=ä#ü") == \
        "https://xn--mnchen-3ya.example/stra%C3%9Fe?q=%C3%A4#%C3%BC"
    assert iri_to_uri("https://example.com/a%20b") == "https://example.com/a%20b"
    assert iri_to_uri("https://user@Bücher.Example:8443/ü") == "https://user@xn--bcher-kva.Example:8443/%C3%BC"


def test_turn_without_level_uses_record_binding():
    events = copy.deepcopy(EVENTS)
    for e in events:
        if "turn" in e:
            e["turn"].pop("privacy_level")
    rec = copy.deepcopy(RECORD)
    rec["bindings"]["ct"]["privacy_level"] = "intent"
    view = build_view(events, [rec], OPTS)
    turns = [e["turn"] for e in view.sessions[0]["events"] if "turn" in e]
    assert {t["privacy_level"] for t in turns} == {"intent"}
    assert not any("query_text" in t or "response_text" in t for t in turns)
    assert view.records[rec["record_id"]]["redacted"] is True


def test_include_tier_adds_to_defaults():
    view = build_view(EVENTS, [RECORD], ViewOptions(include_tiers=("retrieved", "tool", "user")))
    grounded = [e for e in view.sessions[0]["events"] if e["type"] == "content_grounded"]
    assert len(grounded) == 5
    assert ct_violations(view.sessions[0]) == []


def test_ct_id_collision_is_refused():
    events = copy.deepcopy(EVENTS)
    events[1]["event_id"] = "0B6F6C3E-2D0F-4B8A-9A52-5F1B2C3D4E5F"
    events[2]["event_id"] = "0b6f6c3e-2d0f-4b8a-9a52-5f1b2c3d4e5f"
    with pytest.raises(ValueError, match="collide"):
        build_view(events, [RECORD], OPTS)


def test_prohibited_retrieval_field_dropped():
    events = copy.deepcopy(EVENTS)
    events[1]["data"]["ip_hash"] = "sha256:" + "0" * 64
    view = build_view(events, [RECORD], OPTS)
    assert view.report["dropped_fields"][0]["fields"] == ["ip_hash"]
    assert ct_violations(view.sessions[0]) == []


def test_cli_view(tmp_path, capsys):
    rc = spur_main(["view", "--events", str(FIX / "session.jsonl"),
                    "--records", str(FIX / "sentence-level.json"),
                    "--agent-id", "agent.example.com", "--record-base-url", "https://records.example.com/r/",
                    "--out", str(tmp_path)])
    assert rc == 0
    assert len(list((tmp_path / "ct").glob("session-*.json"))) == 1
    assert (tmp_path / "records" / f"{RECORD['record_id']}.json").exists()
    assert json.loads((tmp_path / "findings.json").read_text())["report"]["findings"]


def test_cli_rejects_invalid_input(tmp_path):
    pytest.importorskip("map_validate")  # input checks need map-validate
    bad = FIX / "dangling-presentation-ref.jsonl"
    assert spur_main(["view", "--events", str(bad), "--out", str(tmp_path)]) == 1
