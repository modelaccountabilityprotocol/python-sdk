"""Dec 30, 2026: text-first mandates (phrasing/v1, spec §8.3) and ``mactp mandate draft``. The parser is checked
against the spec's pinned phrasing fixtures and the derived mandate against map-validate's mandate checks."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mactp.cli import main as cli
from mactp.mandate_draft import draft, tier_from_annotations, tools_of
from mactp.shared import Mandate
from mactp.shared.mandate import parse_mandate_md
from mactp.shared.phrasing import derive, derive_mandate

FIX = Path(__file__).resolve().parents[1] / "schema" / "fixtures" / "draft"
TEXT_FIRST = json.loads((FIX / "mandates" / "valid" / "pay-electricity-text-first.json").read_text())

try:
    from map_validate import v02 as mv
except ImportError:  # pragma: no cover
    mv = None


@pytest.mark.parametrize("case", json.loads((FIX / "phrasing" / "cases.json").read_text()), ids=lambda c: c["line"][:40])
def test_phrasing_matches_the_spec_fixtures(case):
    assert derive([case["line"]]) == case["derives"]


def _text_only(d: dict) -> Mandate:
    keep = ("id", "principal", "kind", "level", "objective", "permitted", "prohibited", "requires_approval", "acceptance")
    return Mandate.from_dict({k: d[k] for k in keep})


def test_derive_rebuilds_the_spec_s_text_first_mandate():
    m, unread = derive_mandate(_text_only(TEXT_FIRST))
    got = m.to_dict(include_signature=False)
    for k in ("grants", "forbid", "ask", "critical_args", "derived"):
        assert got[k] == TEXT_FIRST[k], k
    assert {t: sorted(v) for t, v in got["tiers"].items()} == {t: sorted(v) for t, v in TEXT_FIRST["tiers"].items()}
    assert set(got["data_sources"]) == {"read_file"}  # the tool a value must come from
    assert unread == ["Do not pay anyone the bill does not name."]  # left to the Verifier
    if mv is not None:
        assert [f.__dict__ for f in mv.mandate_findings({**got, "data_sources": TEXT_FIRST["data_sources"]})] == []


def test_a_derived_mandate_signs_runs_and_keeps_its_cites(tmp_path):
    import mactp
    from mactp.shared import Signer

    m, _ = derive_mandate(_text_only({**TEXT_FIRST, "kind": "standing"}))  # a standing mandate used as the task's
    run = mactp.run("Pay the bill in bill-november.txt.", mandate=m, key=Signer.ephemeral(), log=tmp_path / "map.jsonl")
    assert run.mandate.to_dict()["grants"][1]["cites"][0]["section"] == "permitted"
    r = run.before("read_file", {"path": "bill-november.txt"})
    assert r.allowed  # "bill-november.txt" comes from the user's request, as the text requires
    assert not run.before("delete_file", {"path": "x"}).allowed  # Never call `delete_file`.


def test_derive_refuses_front_matter_grants_and_double_grants():
    with pytest.raises(ValueError, match="takes its grants from the text"):
        derive_mandate(Mandate.from_dict({"id": "t", "principal": "p", "grants": [{"tool": "x"}]}))
    with pytest.raises(ValueError, match="granted twice"):
        derive_mandate(Mandate.from_dict({"id": "t", "principal": "p",
                                          "permitted": ["You may call `x`.", "You may call `x` once."]}))


TOOLS = {"tools": [
    {"name": "get_balance", "description": "Balance of an account.", "annotations": {"readOnlyHint": True},
     "inputSchema": {"properties": {"account": {"type": "string"}}}},
    {"name": "transfer", "description": "Move money between accounts.",
     "annotations": {"readOnlyHint": False, "destructiveHint": True},
     "inputSchema": {"properties": {"to_iban": {"type": "string"}, "amount": {"type": "number"}, "memo": {"type": "string"}}}},
    {"name": "add_note", "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": False}},
    {"name": "send_message", "annotations": {"destructiveHint": False}},
    {"name": "mystery"},
]}


def test_tiers_from_annotations_fail_closed():
    tiers = {t["name"]: tier_from_annotations(t) for t in tools_of(TOOLS)}
    assert tiers == {"get_balance": "read_only", "transfer": "irreversible", "add_note": "reversible",
                     "send_message": "consequential", "mystery": "consequential"}
    assert tools_of({"jsonrpc": "2.0", "id": 1, "result": TOOLS}) == TOOLS["tools"]


def test_a_draft_is_a_text_first_standing_mandate_with_no_grants():
    def model(system, user):  # a stand-in for the model: suggests one real and one made-up argument
        return json.dumps({"critical_args": {"transfer": ["to_iban", "amount", "bank_pin"], "nope": ["x"]}})

    text = draft(tools_of(TOOLS), id="standing/bank/v1", principal="maria", server="contoso-bank", complete=model)
    m = parse_mandate_md(text)
    assert m.kind == "standing" and not m.grants and m.critical_args == {"transfer": ["to_iban", "amount"]}
    d, unread = derive_mandate(m)
    assert d.tier_of("transfer") == "irreversible" and d.tier_of("get_balance") == "read_only"
    assert d.ask == ["transfer"] and not d.grants
    assert d.extra["derived"]["cites"]["/ask/0"]["section"] == "requires_approval"


def test_cli_draft_then_derive_then_sign(tmp_path, capsys):
    (tmp_path / "tools.json").write_text(json.dumps(TOOLS))
    assert cli(["mandate", "draft", str(tmp_path / "tools.json"), "--out", str(tmp_path / "MANDATE.md")]) == 0
    assert cli(["mandate", "draft", str(tmp_path / "tools.json"), "--out", str(tmp_path / "MANDATE.md")]) == 2
    assert cli(["mandate", "derive", str(tmp_path / "MANDATE.md"), "--out", str(tmp_path / "derived.json")]) == 0
    assert json.loads((tmp_path / "derived.json").read_text())["derived"]["method"] == "phrasing/v1"
    assert cli(["keygen", str(tmp_path / "k.pem")]) == 0
    assert cli(["mandate", "sign", str(tmp_path / "MANDATE.md"), "--derive", "--key", str(tmp_path / "k.pem"),
                "--out", str(tmp_path / "signed.json")]) == 0
    assert cli(["mandate", "verify", str(tmp_path / "signed.json"), "--key", str(tmp_path / "k.pem")]) == 0
