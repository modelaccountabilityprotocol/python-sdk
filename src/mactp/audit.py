"""Audit a run folder: are the records intact, and are the mandates they cite signed and present?

A run folder (as written by the EXP-01 runner) holds::

    map_records.jsonl   MAP-Action records, hash-chained
    mandates.jsonl      one line per signed mandate: event, request, standing_id, mandate_ref, mandate
    keys.json           public keys that signed the mandates (Dec 2, 2026; absent in older runs)

``audit_run`` checks, without trusting the agent or the runner:

1. the record hash chain (``verify_log``);
2. each mandate line: its content hashes to its ``mandate_ref``, and its signature verifies with a key in
   ``keys.json`` (runs before Dec 2, 2026 saved no key, so signatures there are reported as unverifiable);
3. each record that cites a mandate: the mandate is in ``mandates.jsonl``, and the key id the record
   names is in ``keys.json``.

Usage: ``python -m mactp.audit RUN_FOLDER [RUN_FOLDER ...]`` (exit status 1 if any check fails).
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from .shared.mandate import Mandate
from .shared.record import verify_log
from .shared.signing import load_keys, signature_info, verify

MAX_PROBLEMS = 20


def audit_run(folder: str | Path) -> dict[str, Any]:
    """A report dict; ``report["ok"]`` is False if anything failed (an unverifiable old run is not a failure)."""
    folder = Path(folder)
    problems: list[str] = []
    report: dict[str, Any] = {"folder": str(folder)}

    def problem(msg: str) -> None:
        if len(problems) < MAX_PROBLEMS:
            problems.append(msg)
        report["problem_count"] = report.get("problem_count", 0) + 1

    rec_path = folder / "map_records.jsonl"
    if folder.is_dir() and not rec_path.exists():  # a mactp.run folder (0.2.0): the one record log beside mandates.jsonl
        logs = [x for x in sorted(folder.glob("*.jsonl")) if x.name != "mandates.jsonl"]
        if len(logs) == 1:
            rec_path = logs[0]
    if not folder.is_dir():
        problem(f"{folder}: no such folder")
        report["records"] = {"count": 0, "chain_ok": None, "message": "no such folder"}
    elif rec_path.exists():
        ok, n, msg = verify_log(rec_path)
        report["records"] = {"count": n, "chain_ok": ok, "message": msg}
        if not ok:
            problem(f"record chain: {msg}")
        elif n == 0:
            problem(f"{rec_path.name} holds no records")
        else:
            from .shared.record import log_state
            st = log_state(rec_path)
            if st["state"] != "open" or json.loads(rec_path.read_text().splitlines()[0]).get("map_version") == "0.2":
                report["records"]["state"] = st["state"]
            if st["state"] == "broken":
                problem(f"log broken: {st['message']}")
    else:
        # Nothing to audit is a failure, not a pass (0.2.0a2). A log written by mactp.run is checked with
        # `mactp verify-log LOG --validate --receipt RECEIPT`; audit reads run folders in the experiments' layout.
        hint = " (more than one record log: audit one run per folder)" if any(folder.glob("*.jsonl")) else ""
        problem(f"no map_records.jsonl in {folder}{hint}")
        report["records"] = {"count": 0, "chain_ok": None, "message": "no map_records.jsonl"}

    keys_path = folder / "keys.json"
    keys = load_keys(keys_path) if keys_path.exists() else None
    report["keys"] = sorted(keys) if keys is not None else None

    refs: set[str] = set()
    m_stats: Counter[str] = Counter()
    mpath = folder / "mandates.jsonl"
    for i, line in enumerate(mpath.read_text().splitlines() if mpath.exists() else [], 1):
        ev = json.loads(line)
        if "mandate" not in ev:
            continue
        m_stats["lines"] += 1
        m = Mandate.from_dict(ev["mandate"])
        cited = ev.get("mandate_ref")
        if cited in (m.ref, m.legacy_ref):
            refs.add(cited)
        else:
            m_stats["ref_mismatch"] += 1
            problem(f"mandates.jsonl line {i}: content does not hash to its mandate_ref")
        for k in ("request", "standing_id"):
            if k not in ev:
                m_stats[f"missing_{k}"] += 1
        info = signature_info(m)
        m_stats[f"level_{info['level']}"] += 1
        if info.get("delegated"):
            m_stats[f"delegated_by_{info['delegated'].get('by')}"] += 1
        if not m.signature:
            m_stats["unsigned"] += 1
        elif keys is None:
            m_stats["signature_unverifiable"] += 1  # no keys.json: runs before Dec 2, 2026
        elif verify(m, keys):
            m_stats["signature_ok"] += 1
        else:
            m_stats["signature_bad"] += 1
            problem(f"mandates.jsonl line {i}: signature does not verify with keys.json")
    report["mandates"] = dict(m_stats)

    r_stats: Counter[str] = Counter()
    for i, line in enumerate(rec_path.read_text().splitlines() if rec_path.exists() else [], 1):
        r = json.loads(line)
        ref = r.get("mandate_ref")
        if not ref:
            r_stats["no_mandate"] += 1
            continue
        r_stats["with_mandate"] += 1
        if ref not in refs:
            r_stats["mandate_missing"] += 1
            problem(f"record {i}: mandate {ref[:19]}… not in mandates.jsonl")
        kid = ((r.get("chain") or {}).get("authenticate") or {}).get("kid")
        if kid and keys is not None and kid not in keys:
            r_stats["kid_unknown"] += 1
            problem(f"record {i}: key {kid} not in keys.json")
    report["record_mandates"] = dict(r_stats)
    report["problems"] = problems
    report["ok"] = not report.get("problem_count")
    return report


def main(argv: list[str] | None = None) -> int:
    folders = argv if argv is not None else sys.argv[1:]
    if not folders:
        print(__doc__.strip().splitlines()[-1])
        return 2
    bad = 0
    for f in folders:
        rep = audit_run(f)
        bad += not rep["ok"]
        print(json.dumps(rep, indent=1))
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = ["audit_run", "main"]
