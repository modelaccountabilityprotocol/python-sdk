"""mactp-ct: the Content Telemetry 1.0 (SPUR) view of MAP data (was `map-spur` in map-validate).

    mactp-ct view --records LOG.jsonl... --out DIR [options]             # MAP 0.2: records carry citations
    mactp-ct view --events EVENTS.jsonl --records REC.json... --out DIR [options]
    mactp-ct view --records REC.json... --assert-ingestion --out DIR [options]   # MAP 0.1, records only
    mactp-ct derive --records REC.json... [--events EVENTS.jsonl]

`view` writes, under DIR:
    ct/session-<uuid>.json   one CT 1.0 session document per MAP session
    records/<record_id>.json each record as served at its data.evidence ref
                             (redacted where the paired CT turn requires it)
    findings.json            MAP measurement events and the projection report

`derive` prints the MAP measurement events for the records as JSON Lines (for 0.2 records: the
findings from evidence_weights and, when present, the attribution extension).

A .jsonl file given to --records is a MAP 0.2 log (one record per line). One run of the tool takes
records of one map_version.

Inputs are validated with map-validate first when it is installed (else they are not checked). Exit status: 0 ok, 1 invalid
input, 2 usage or I/O error.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .view import DEFAULT_TIERS, ViewOptions, build_view, derive_measurements, record_ref


def load_events(path: str) -> list[dict]:
    text = Path(path).read_text("utf-8")
    if path.endswith(".jsonl"):
        return [json.loads(line) for line in text.splitlines() if line.strip()]
    doc = json.loads(text)
    return doc if isinstance(doc, list) else [doc]


def _dump(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _inputs(args) -> tuple[list[dict], list[dict]] | None:
    events = [e for p in (args.events or []) for e in load_events(p)]
    records, origin = [], []  # a .jsonl file is a MAP 0.2 log: one record per line
    for p in args.records or []:
        docs = load_events(p) if p.endswith(".jsonl") else [json.loads(Path(p).read_text("utf-8"))]
        records += docs
        origin += [p] * len(docs)
    try:
        from .checks import validate, validate_stream
    except ImportError:  # jsonschema is optional (mactp[ct]): without it inputs are not checked
        return events, records
    bad = [f"events: {f}" for f in validate_stream(events)]
    for p, r in zip(origin, records):
        bad += [f"{p}: {f}" for f in validate(r, "record")]
    if bad:
        print("invalid input:", *bad, sep="\n  ", file=sys.stderr)
        return None
    return events, records


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="mactp-ct", description="SPUR / Content Telemetry view of MAP data.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("view", help="project MAP events and records onto CT 1.0")
    d = sub.add_parser("derive", help="print MAP measurement events for records")
    for p in (v, d):
        p.add_argument("--events", action="append", help="MAP events (.jsonl or JSON array); repeatable")
        p.add_argument("--records", nargs="*", help="MAP record files (.json), or MAP 0.2 logs (.jsonl)")
        p.add_argument("--record-base-url", default="https://records.invalid/r/",
                       help="record refs are this + record_id (default: %(default)s)")
    v.add_argument("--out", required=True, help="output directory")
    v.add_argument("--agent-id", help="CT session agent_id")
    v.add_argument("--assert-ingestion", action="store_true",
                   help="records only: assert that each record's chunks were placed in context "
                        "(emits content_grounded); citations still need content_cited events")
    v.add_argument("--default-privacy", default="minimal", choices=["full", "summary", "intent", "minimal"],
                   help="privacy level when no turn event or binding gives one (default: %(default)s)")
    v.add_argument("--include-tier", action="append", choices=["system", "operator", "user", "retrieved", "tool"],
                   help=f"also report content of this tier as content_grounded (always: {', '.join(DEFAULT_TIERS)})")
    v.add_argument("--conformance-level", choices=["retrieval", "grounding", "citation"])
    args = ap.parse_args(argv)

    try:
        loaded = _inputs(args)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"cannot read input: {exc}", file=sys.stderr)
        return 2
    if loaded is None:
        return 1
    events, records = loaded

    if args.cmd == "derive":
        cited = [e for e in events if e["type"] == "content_cited"]
        for r in records:
            if r.get("map_version") == "0.2":
                from .v02 import derive_findings
                from .view import citation_type
                for m in derive_findings(r, record_ref(r, args.record_base_url), citation_type):
                    print(json.dumps(m, ensure_ascii=False))
                continue
            ctx = r.get("context", {})
            cits = [c for c in cited if (c.get("session_id"), c["output_id"]) ==
                    (ctx.get("session_id"), ctx.get("output_id"))]
            for m in derive_measurements(r, record_ref(r, args.record_base_url), cits):
                print(json.dumps(m, ensure_ascii=False))
        return 0

    opts = ViewOptions(agent_id=args.agent_id, record_base_url=args.record_base_url,
                       assert_ingestion=args.assert_ingestion, default_privacy=args.default_privacy,
                       include_tiers=tuple(dict.fromkeys(DEFAULT_TIERS + tuple(args.include_tier or ()))),
                       conformance_level=args.conformance_level)
    try:
        view = build_view(events, records, opts)
    except ValueError as exc:
        print(f"cannot project: {exc}", file=sys.stderr)
        return 1
    out = Path(args.out)
    for s in view.sessions:
        _dump(out / "ct" / f"session-{s['session_id']}.json", s)
    for rid, r in view.records.items():
        _dump(out / "records" / f"{rid}.json", r)
    _dump(out / "findings.json", view.findings())
    n = sum(len(s["events"]) for s in view.sessions)
    print(f"wrote {len(view.sessions)} CT session(s) with {n} events, {len(view.records)} record(s), "
          f"{len(view.report.get('findings', []))} finding(s) to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
