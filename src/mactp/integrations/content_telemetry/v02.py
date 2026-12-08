"""Content Telemetry export for MAP 0.2 records (SPEC-0.2-draft §4, binding README §12).

A 0.2 record already says what was in the step's context (sources and chunks) and what its output
cites (``citations``), so the CT lifecycle events ``content_grounded`` and ``content_cited`` come
straight from the records; no event stream or ``--assert-ingestion`` is needed. Lifecycle events only
the host sees (retrieval, presentation, engagement, turns) can still be passed in, in the binding's
event format, and are projected as before.

Findings come from what the record carries:

* always: each ``evidence_weights`` entry (``citation-count/v1`` and any other method), summarised;
* with the attribution extension (``extensions.attribution``): citation verdicts, content that
  supports the output but was never cited, and content that argues against it, per attribution run.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any, Iterable

SUPPORTING = ("supports", "qualifies")
TAU_CONTEST = 0.5
EVIDENCE_KINDS = ("document", "tool_result", "agent_output", "memory")
CT_EVIDENCE_SCHEME_02 = "https://modelaccountabilityprotocol.io/map/0.2"


def ctx_of(rec: dict) -> dict:
    """Join keys for a 0.2 record: ``context`` when present; else the run is the session and the
    output is ``output.output_ref`` (or the record id)."""
    ctx = dict(rec.get("context") or {})
    ctx.setdefault("session_id", rec["step"]["run_id"])
    if rec.get("output") is not None:
        ctx.setdefault("output_id", rec["output"].get("output_ref") or rec["record_id"])
    return ctx


def content_identity(rec: dict, src: dict) -> tuple[dict, str | None]:
    """CT needs content identity on content events. Use the source's own; else derive a stable id
    (a tool result is named by the call it came from). Returns (identity, derived id or None)."""
    ident = {k: src[k] for k in ("content_url", "content_id") if src.get(k)}
    if ident:
        return ident, None
    if src.get("call_ref"):
        cr = src["call_ref"]
        cid = f"map:call:{cr['record_id']}:{cr['action_id']}"
    elif src.get("record_ref"):
        cid = f"map:record:{src['record_ref']['record_id']}"
    else:
        cid = f"map:{rec['record_id']}:{src['source_id']}"
    return {"content_id": cid}, cid


def records_to_events(records: list[dict], events: Iterable[dict], include_tiers: tuple[str, ...]) -> tuple[list[dict], dict]:
    """Lifecycle events from 0.2 records: one ``content_ingested`` per chunk of an evidence source,
    one ``content_cited`` per citation. Citations of an output that the event stream already cites
    are left to the stream. Returns (events, report notes)."""
    cited_outputs = {(e.get("session_id"), e.get("output_id")) for e in events if e["type"] == "content_cited"}
    out: list[dict] = []
    notes: dict[str, Any] = defaultdict(list)
    for rec in records:
        ctx = ctx_of(rec)
        sid, tid, rid = ctx["session_id"], ctx.get("turn_id"), rec["record_id"]
        keys = {"session_id": sid, **({"turn_id": tid} if tid else {})}
        sources = {s["source_id"]: s for s in rec.get("sources") or []}
        chunks = {c["chunk_id"]: c for c in rec.get("chunks") or []}
        for ch in rec.get("chunks") or []:
            src = sources[ch["source_id"]]
            if src.get("kind", "document") not in EVIDENCE_KINDS:
                continue  # the request and the mandate are not content anyone owns
            tier = src.get("tier", "retrieved")
            if tier not in include_tiers:
                notes["skipped_tiers"].append({"record_id": rid, "chunk_id": ch["chunk_id"], "tier": tier})
                continue
            ident, derived = content_identity(rec, src)
            if derived:
                notes["derived_content_ids"].append({"record_id": rid, "source_id": src["source_id"], "content_id": derived})
            data = {"scope": "turn", "tier": tier, "chunk_id": ch["chunk_id"], "content_hash": ch["content_hash"]}
            for k in ("chars", "media_type"):
                if k in ch:
                    data[k] = ch[k]
            if src.get("content_version"):
                data["content_version"] = src["content_version"]
            out.append({"event_id": f"{rid}.grounded.{ch['chunk_id']}", "type": "content_ingested",
                        "timestamp": rec["issued_at"], "observer": "agent", **keys, **ident, "data": data,
                        **({"bindings": {"ct": src["bindings"]["ct"]}} if (src.get("bindings") or {}).get("ct") else {})})
        if not rec.get("citations"):
            continue
        oid = ctx["output_id"]
        if (sid, oid) in cited_outputs:
            notes["citations_from_events"].append({"record_id": rid, "output_id": oid})
            continue
        segs = {g["segment_id"]: g for g in rec.get("segments") or []}
        for c in rec["citations"]:
            src = sources[c["source_id"]]
            ident, derived = content_identity(rec, src)
            if derived:
                notes["derived_content_ids"].append({"record_id": rid, "source_id": src["source_id"], "content_id": derived})
            data: dict[str, Any] = {}
            if c.get("usage"):
                data["usage"] = c["usage"]
            ch = chunks.get(c.get("chunk_id") or "")
            if ch:
                data["chunk_id"] = ch["chunk_id"]
                data["content_hash"] = ch["content_hash"]
            seg = segs.get(c["segment_id"]) or {}
            if seg.get("excerpt_hash"):
                data["excerpt_hash"] = seg["excerpt_hash"]
            if "chars" in seg:
                data["excerpt_chars"] = seg["chars"]
            ev = {"event_id": f"{rid}.cited.{c['citation_id']}", "type": "content_cited",
                  "timestamp": rec["issued_at"], "observer": "agent", **keys, "output_id": oid, **ident, "data": data}
            ctb = (c.get("bindings") or {}).get("ct")
            if ctb:
                ev["bindings"] = {"ct": ctb}
            out.append(ev)
    if notes.get("derived_content_ids"):  # one line per (record, source)
        seen, uniq = set(), []
        for d in notes["derived_content_ids"]:
            if (d["record_id"], d["source_id"]) not in seen:
                seen.add((d["record_id"], d["source_id"]))
                uniq.append(d)
        notes["derived_content_ids"] = uniq
    return out, dict(notes)


# ---------- findings ----------

def _verdict(edges: list[dict], claimed: str | None, citation_type) -> dict:
    out: dict[str, Any] = {}
    if claimed:
        out["claimed_usage"] = claimed
    if not edges:
        return {"verdict": "no_evidence", **out}
    supporting = [e for e in edges if e["stance"] in SUPPORTING]
    refuting = [e for e in edges if e["stance"] == "refutes"]
    if claimed == "rebuttal" and refuting:
        best, verdict = max(refuting, key=lambda e: e["entailment"]), "consistent"
    elif supporting:
        best = max(supporting, key=lambda e: e["entailment"])
        measured = best.get("usage")
        mismatch = claimed and measured and citation_type(claimed) != citation_type(measured)
        verdict = "usage_mismatch" if mismatch else "consistent"
    elif refuting and max(e["entailment"] for e in refuting) >= TAU_CONTEST:
        best, verdict = max(refuting, key=lambda e: e["entailment"]), "refuted"
    else:
        best, verdict = max(edges, key=lambda e: e["entailment"]), "unsupported"
    out.update({"verdict": verdict, "stance": best["stance"], "entailment": best["entailment"],
                "unit_ids": sorted({e.get("segment_id") or e.get("claim_id") for e in edges}), "chunk_id": best["chunk_id"]})
    if best.get("usage"):
        out["measured_usage"] = best["usage"]
    return out


def _citation_edges(rec: dict, run: dict, c: dict) -> list[dict]:
    """Edges of one attribution run that bear on one citation: those naming it; else those on the
    cited chunk (or any chunk of the cited source) for the cited segment or claims anchored in it."""
    explicit = [e for e in run["edges"] if e.get("citation_id") == c["citation_id"]]
    if explicit:
        return explicit
    chunk_src = {ch["chunk_id"]: ch["source_id"] for ch in rec.get("chunks") or []}
    claims = {k["claim_id"] for k in run.get("claims") or [] if any(a["segment_id"] == c["segment_id"] for a in k["anchors"])}

    def on_cited(e: dict) -> bool:
        return e["chunk_id"] == c["chunk_id"] if c.get("chunk_id") else chunk_src.get(e["chunk_id"]) == c["source_id"]

    return [e for e in run["edges"] if on_cited(e) and (e.get("segment_id") == c["segment_id"] or e.get("claim_id") in claims)]


def derive_findings(rec: dict, ref: dict, citation_type) -> list[dict]:
    """MAP-side findings for one 0.2 record, shaped like the 0.1 measurement events so the report
    treats both alike. Never projected into CT."""
    ctx = ctx_of(rec)
    rid = rec["record_id"]
    base = {"map_version": "0.2", "timestamp": rec["issued_at"], "observer": "scorer",
            "session_id": ctx["session_id"], **({"output_id": ctx["output_id"]} if "output_id" in ctx else {}),
            "record": ref}
    out = []
    for w in rec.get("evidence_weights") or []:
        out.append({**base, "event_id": f"{rid}.weights.{w['method']}", "type": "evidence_weights",
                    "data": {"method": w["method"], "sources": w["sources"], **({"metrics": w["metrics"]} if "metrics" in w else {})}})
    runs = ((rec.get("extensions") or {}).get("attribution") or {}).get("runs") or []
    chunk_src = {ch["chunk_id"]: ch["source_id"] for ch in rec.get("chunks") or []}
    cits = rec.get("citations") or []
    for k, run in enumerate(runs):
        tag = f"{run['method']}#{k}"
        cited_chunks = set()
        for c in cits:
            edges = _citation_edges(rec, run, c)
            cited_chunks |= {e["chunk_id"] for e in edges}
            out.append({**base, "event_id": f"{rid}.verified.{c['citation_id']}.{tag}", "type": "citation_verified",
                        "citation_ref": c["citation_id"], "data": {"method": run["method"], **_verdict(edges, c.get("usage"), citation_type)}})
        cited_sources = {c["source_id"] for c in cits}
        by_chunk: dict[str, list[dict]] = defaultdict(list)
        for e in run["edges"]:
            by_chunk[e["chunk_id"]].append(e)
        for chunk_id, edges in by_chunk.items():
            sup = [e for e in edges if e["stance"] in SUPPORTING and e.get("contribution", 0) > 0]
            if sup:
                cited = chunk_id in cited_chunks or chunk_src.get(chunk_id) in cited_sources
                out.append({**base, "event_id": f"{rid}.attributed.{chunk_id}.{tag}", "type": "content_attributed",
                            "data": {"method": run["method"], "chunk_id": chunk_id, "source_id": chunk_src.get(chunk_id),
                                     "unit_ids": sorted({e.get("segment_id") or e.get("claim_id") for e in sup}),
                                     "contribution": round(sum(e["contribution"] for e in sup), 4), "cited": cited}})
            ref_edges = [e for e in edges if e["stance"] == "refutes" and e["entailment"] >= TAU_CONTEST]
            if ref_edges:
                out.append({**base, "event_id": f"{rid}.contested.{chunk_id}.{tag}", "type": "content_contested",
                            "data": {"method": run["method"], "chunk_id": chunk_id, "source_id": chunk_src.get(chunk_id),
                                     "unit_ids": sorted({e.get("segment_id") or e.get("claim_id") for e in ref_edges}),
                                     "max_entailment": max(e["entailment"] for e in ref_edges)}})
    return out


def redact(record: dict) -> dict:
    """The 0.2 redacted form (SPEC-0.2-draft §4.6): no chunk text, argument values, outcome content,
    rationale text, or claim text in the attribution extension. Selectors and hashes stay."""
    import copy

    r = copy.deepcopy(record)
    r["redacted"] = True
    for c in r.get("chunks") or []:
        c.pop("text", None)
    for a in r.get("actions") or []:
        for arg in a.get("arguments") or []:
            arg.pop("value", None)
        if a.get("rationale"):
            a["rationale"].pop("text", None)
    for o in r.get("outcomes") or []:
        (o.get("output") or {}).pop("content", None)
    for run in ((r.get("extensions") or {}).get("attribution") or {}).get("runs") or []:
        for c in run.get("claims") or []:
            c.pop("text", None)
    return r
