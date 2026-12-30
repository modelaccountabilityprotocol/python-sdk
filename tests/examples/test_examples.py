"""Every example in examples/manifest.toml runs and decides as its expected.json says (SDK 0.2.0)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    tomllib = None

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "examples"
SPEC_SRC = next((p for d in ("map", "map-spec") if (p := ROOT.parent / d / "src").is_dir()), None)


def _manifest() -> list[dict]:
    text = (EXAMPLES / "manifest.toml").read_text()
    if tomllib is not None:
        return tomllib.loads(text)["example"]
    out: list[dict] = []  # 3.10: the manifest's own simple shape ([[example]] blocks of key = value)
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line == "[[example]]":
            out.append({})
        elif "=" in line and out:
            k, v = (x.strip() for x in line.split("=", 1))
            out[-1][k] = json.loads(v.lower() if v in ("true", "false") else v)
    return out


EXAMPLES_LISTED = _manifest()


def test_every_example_folder_is_listed():
    folders = {p.name for p in EXAMPLES.iterdir() if (p / "run.py").is_file()}
    assert folders == {e["name"] for e in EXAMPLES_LISTED}


@pytest.mark.parametrize("ex", EXAMPLES_LISTED, ids=lambda e: e["name"])
def test_example_runs_and_decides_as_expected(ex):
    if not ex.get("offline"):
        pytest.skip("needs a model or a network")
    folder = EXAMPLES / ex["name"]
    env = dict(os.environ)
    if SPEC_SRC is not None:
        env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(SPEC_SRC), env.get("PYTHONPATH")]))
    r = subprocess.run([sys.executable, str(folder / "run.py")], capture_output=True, text=True, env=env, timeout=120)
    assert r.returncode == 0, r.stdout + r.stderr
    recs = [json.loads(x) for x in (folder / "out" / "map.jsonl").read_text().splitlines()]
    got = [[a["tool"], a["authorization"]["decision"], (a["authorization"].get("resolution") or {}).get("decision"),
            next(c.get("rule") for c in a["authorization"]["checks"] if c["kind"] == "rule")]
           for rec in recs for a in rec.get("actions") or []]
    assert got == json.loads((folder / "expected.json").read_text())
