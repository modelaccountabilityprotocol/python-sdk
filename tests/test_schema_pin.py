"""The MAP schemas and fixtures pinned from map-spec (schema/PINNED.json): unchanged, and the SDK's
validator agrees with map-spec's fixtures on what the schema accepts."""
import hashlib
import json
import sys
from pathlib import Path

import pytest

pytest.importorskip("jsonschema")

from mactp.shared.schema import schema_errors  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PIN = json.loads((ROOT / "schema" / "PINNED.json").read_text())
FX = ROOT / "schema" / "fixtures" / "draft"
sys.path.insert(0, str(ROOT / "tools"))
from pin_schema import tree_digest  # noqa: E402


def load_log(p):
    return [json.loads(x) for x in Path(p).read_text("utf-8").splitlines() if x.strip()]


def test_pinned_schemas_unchanged():
    for name, digest in PIN["files"].items():
        got = "sha256:" + hashlib.sha256((ROOT / "schema" / "draft" / name).read_bytes()).hexdigest()
        assert got == digest, f"{name} differs from PINNED.json; re-run tools/pin_schema.py"


def test_pinned_fixtures_unchanged():
    assert tree_digest(FX) == PIN["fixtures"], "fixtures differ from PINNED.json; re-run tools/pin_schema.py"


@pytest.mark.parametrize("path", sorted((FX / "logs" / "valid").glob("*.jsonl")), ids=lambda p: p.stem)
def test_valid_logs_pass_the_schema(path):
    for rec in load_log(path):
        assert schema_errors(rec) == [], rec["step"].get("step_id")


@pytest.mark.parametrize("path", sorted((FX / "mandates" / "valid").glob("*.json")), ids=lambda p: p.stem)
def test_valid_mandates_pass_the_schema(path):
    assert schema_errors(json.loads(path.read_text()), "mandate") == []


def _expected(sub):
    return sorted(json.loads((FX / sub / "invalid" / "expected.json").read_text()).items())


@pytest.mark.parametrize("name,code", [x for x in _expected("records") if x[1] == "MAP-SCHEMA"])
def test_schema_invalid_records_fail(name, code):
    assert schema_errors(json.loads((FX / "records" / "invalid" / name).read_text()))


@pytest.mark.parametrize("name,code", [x for x in _expected("mandates") if x[1] == "MAP-MANDATE-SCHEMA"])
def test_schema_invalid_mandates_fail(name, code):
    assert schema_errors(json.loads((FX / "mandates" / "invalid" / name).read_text()), "mandate")


def test_sdk_signed_mandate_passes_the_schema():
    from mactp.shared.mandate import Mandate
    from mactp.shared.signing import Signer, sign
    m = Mandate.from_dict(json.loads((FX / "mandates" / "valid" / "norland-root.json").read_text()))
    assert schema_errors(sign(m, Signer.ephemeral()).to_dict(), "mandate") == []
