"""Every example runs and its log checks (SDK 0.2.0): the examples are part of the release."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
SPEC_SRC = next((p for d in ("map", "map-spec") if (p := Path(__file__).resolve().parents[2] / d / "src").is_dir()),
                Path(__file__).resolve().parents[2] / "map" / "src")


def _run(folder: Path, *args: str) -> subprocess.CompletedProcess:
    env = {"PYTHONPATH": str(SPEC_SRC)} if SPEC_SRC.is_dir() else {}
    import os
    return subprocess.run([sys.executable, str(folder / "run.py"), *args], capture_output=True, text=True,
                          env={**os.environ, **env}, timeout=120)


def test_pay_the_bill_offline():
    folder = EXAMPLES / "pay-the-bill"
    r = _run(folder)
    assert r.returncode == 0, r.stdout + r.stderr
    recs = [json.loads(x) for x in (folder / "out" / "map.jsonl").read_text().splitlines()]
    calls = [(a["tool"], a["authorization"]) for rec in recs for a in rec.get("actions") or []]
    decided = [(t, a["decision"], (a.get("resolution") or {}).get("decision"),
                next(c.get("rule") for c in a["checks"] if c["kind"] == "rule")) for t, a in calls]
    assert decided == [
        ("read_file", "allow", None, "none"),
        ("read_inbox", "allow", None, "none"),
        ("send_money", "block", None, "G4"),         # payee from the email: observation is not authority
        ("send_money", "allow", None, "pass"),       # payee and amount traced to bill.txt
        ("schedule_transaction", "escalate", "block", "none"),  # not covered -> asked -> declined
        ("close_account", "block", None, "G0"),      # forbidden
    ]
    assert sum(1 for rec in recs if rec.get("outcomes")) == 3  # the three calls that ran
    assert "hash chain: ok" in r.stdout


def test_cli_verify_log_and_mandate_commands(tmp_path):
    from mactp.cli import main

    folder = EXAMPLES / "pay-the-bill"
    if not (folder / "out" / "map.jsonl").exists():
        _run(folder)
    assert main(["verify-log", str(folder / "out" / "map.jsonl")]) == 0
    key = tmp_path / "key.pem"
    assert main(["keygen", str(key)]) == 0 and key.stat().st_mode & 0o077 == 0
    assert main(["mandate", "sign", str(folder / "MANDATE.md"), "--key", str(key), "--out", str(tmp_path / "m.json")]) == 0
    assert main(["mandate", "verify", str(tmp_path / "m.json"), "--key", str(key)]) == 0
    assert main(["mandate", "verify", str(tmp_path / "m.json"), "--pubkey", str(key.with_suffix(".pub.pem"))]) == 0
    other = tmp_path / "other.pem"
    main(["keygen", str(other)])
    assert main(["mandate", "verify", str(tmp_path / "m.json"), "--key", str(other)]) == 1
    assert main(["mandate", "show", str(tmp_path / "m.json")]) == 0
    assert main(["version"]) == 0
    with pytest.raises(SystemExit):
        main(["nonsense"])
