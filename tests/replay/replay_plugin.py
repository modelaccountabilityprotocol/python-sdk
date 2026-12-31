"""pytest plugin: record every MAP-Action preview record (``map_version: "0.2-draft"``) the Engine writes while
the tests run, with random ids and the clock fixed so two runs of the same code write the same records.

    REPLAY_OUT=/tmp/now.tsv pytest -p replay_plugin tests/test_core.py ...   (tests/replay on PYTHONPATH)

Each line is ``<test node id> TAB <record JSON>``. ``compare.py`` compares two such files. Used by
``test_preview_replay.py`` here, and by the experiments' replay (actai ``experiments/tools/replay``).
"""
import itertools
import json
import os
import time
import uuid

import pytest

OUT = os.environ["REPLAY_OUT"]


@pytest.fixture(autouse=True)
def _replay(monkeypatch, request):
    ids, clock = itertools.count(1), itertools.count(1)
    monkeypatch.setattr(uuid, "uuid4", lambda: uuid.UUID(int=next(ids)))
    monkeypatch.setattr(time, "time", lambda: 1_800_000_000.0 + next(clock))
    from mactp.server import engine as eng

    orig = eng.Engine.evaluate

    def wrapped(self, *a, **kw):
        d = orig(self, *a, **kw)
        if d.record.get("map_version") == "0.2-draft":
            with open(OUT, "a", encoding="utf-8") as f:
                f.write(request.node.nodeid + "\t" + json.dumps(d.record, default=str) + "\n")
        return d

    monkeypatch.setattr(eng.Engine, "evaluate", wrapped)
    yield
