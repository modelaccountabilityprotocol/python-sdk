"""The MAP-Action preview records (``map_version: "0.2-draft"``) the SDK writes are unchanged.

The published experiment runs are in that format and must stay reproducible, so every change to the SDK is checked
against ``preview-sdk.tsv``: the records the SDK's own tests (``test_core``, ``test_signing``, ``test_vocab``)
write, captured on Dec 12, 2026, with random ids and the clock fixed. Records must match field for field apart
from the per-run fields listed in ``compare.PER_RUN``. The experiments' own records are replayed by the
maintainers' script in actai (``experiments/tools/replay``); see RELEASE.md.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
FILES = ["tests/test_core.py", "tests/test_signing.py", "tests/test_vocab.py"]


def test_preview_records_are_unchanged(tmp_path):
    out = tmp_path / "now.tsv"
    env = {**os.environ, "REPLAY_OUT": str(out),
           "PYTHONPATH": os.pathsep.join(filter(None, [str(HERE), os.environ.get("PYTHONPATH")]))}
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "replay_plugin", "-p", "no:cacheprovider", *FILES],
                       cwd=ROOT, env=env, capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-2000:]
    sys.path.insert(0, str(HERE))
    from compare import compare

    before, after, bad = compare(str(HERE / "preview-sdk.tsv"), str(out))
    assert not bad, (f"{before} records before, {after} after; these tests now write different MAP-Action preview "
                     f"records (if intended, update with tests/replay/compare.py --update): {bad}")
    assert before == after == 38
