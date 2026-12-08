"""Content Telemetry 1.0 (SPUR) export: project MAP events and records onto CT 1.0.

Moved from ``map_validate.spur`` (map-spec) on Dec 8, 2026: Content Telemetry is a binding, not part of
core MAP, and the export is integration code. It reads MAP **0.1** content records (claims, stance,
contribution) and 0.1 events; in 0.2 that data lives in the attribution extension, and a 0.2 version
of this export (from citations and ``evidence_weights``) is still to come.

The projection follows bindings/content-telemetry/README.md. Three rules shape it:

1. **Claims stay claims.** Only MAP lifecycle events (what an agent, origin,
   edge or index says happened) become CT events. MAP measurement events never
   do: CT 1.0 §4.4 puts detection in verification tooling, and CT's event-type
   enum is closed. Measurements reach CT consumers as the MAP record referenced
   from ``data.evidence``.
2. **Nothing is invented.** A CT field is filled only from a MAP field with the
   same meaning. Anything MAP cannot supply is left out, and the report says so.
3. **Privacy follows CT.** Turn fields above the CT privacy level are dropped,
   and a record paired with an ``intent``/``minimal`` turn is served redacted.
   When the level is unknown the view assumes ``minimal``.

``derive_measurements`` computes the MAP measurement events for a record. The
view uses them for its findings report (citations that MAP does not support,
support that was never cited, and so on).
"""
from __future__ import annotations

import copy
import re
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Iterable
from urllib.parse import quote, urlsplit, urlunsplit

import hashlib

from ...shared.jcs import jcs_bytes

# From map_validate.alloc (MAP 0.1 §5): the stances that carry support, the contest threshold, rounding.
SUPPORTING = ("supports", "qualifies")
TAU_CONTEST = 0.5


def _r(x: float) -> float:
    return round(x + 0.0, 4)


def record_digest(record: dict) -> str:
    """The record's digest for CT ``data.evidence``: SHA-256 over its JCS form (MAP 0.1 §11.1); for
    0.2 records without ``attestation.signature`` (SPEC-0.2-draft §2)."""
    if record.get("map_version") == "0.2" and "signature" in (record.get("attestation") or {}):
        record = {**record, "attestation": {k: v for k, v in record["attestation"].items() if k != "signature"}}
    return "sha256:" + hashlib.sha256(jcs_bytes(record)).hexdigest()


def _is_02(record: dict) -> bool:
    return record.get("map_version") == "0.2"


def ctx_of(record: dict) -> dict:
    """Join keys (session, turn, output) for a record of either version."""
    if _is_02(record):
        from .v02 import ctx_of as ctx02
        return ctx02(record)
    return record.get("context", {})

CT_SCHEMA_VERSION = "1.0"
CT_EVIDENCE_SCHEME = "https://modelaccountabilityprotocol.io/map/0.1"

# MAP event type -> CT event type, for the types CT has. MAP-only types are absent.
CT_TYPE = {
    "content_retrieved": "content_retrieved",
    "content_ingested": "content_grounded",
    "content_cited": "content_cited",
    "content_presented": "content_presented",
    "content_engaged": "content_engaged",
    "turn_started": "turn_started",
    "turn_completed": "turn_completed",
}

# MAP usage -> CT citation_type. CT's single label is the projection of MAP's
# usage axis; stance does not enter it (see README, "Stance, usage and citation_type").
CITATION_TYPE = {
    "quote": "direct_quote",
    "paraphrase": "paraphrase",
    "translation": "paraphrase",
    "reference": "reference",
    "rebuttal": "contradiction",
    None: "unclassified",
}

# CT 1.0 §5.5: turn fields forbidden at each privacy level.
PRIVACY_FORBIDDEN = {
    "full": set(),
    "summary": set(),
    "intent": {"query_text", "response_text"},
    "minimal": {"query_text", "response_text", "query_intent", "topics", "response_type",
                "response_mode", "model_id", "ad_rendered"},
}
REDACT_AT = ("intent", "minimal")
CT_PROHIBITED_DATA = ("ip_hash",)  # CT 1.0 §12.1: withdrawn v0.1 fields
CT_TURN_FIELDS = ("privacy_level", "query_text", "response_text", "query_intent", "response_type",
                  "response_mode", "topics", "query_tokens", "response_tokens", "ad_rendered")

# Tiers CT has an owner to route to. system/operator/user content is MAP's
# business (it is scored) but not a content owner's, so it is not reported.
DEFAULT_TIERS = ("retrieved", "tool")

# Namespace for deriving CT UUIDs from MAP identifiers that are not UUIDs.
ID_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://modelaccountabilityprotocol.io/ns/ct-id")
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def ct_uuid(value: str) -> str:
    """A UUID for CT. UUIDs pass through (lower-cased); anything else maps to a
    stable UUIDv5, so joins between MAP identifiers survive the projection."""
    if _UUID.match(value):
        return value.lower()
    return str(uuid.uuid5(ID_NAMESPACE, value))


def iri_to_uri(iri: str) -> str:
    """RFC 3987 §3.1: IDNA-encode the host and percent-encode non-ASCII elsewhere."""
    if iri.isascii():
        return iri
    parts = urlsplit(iri)
    safe = "/:@!$&'()*+,;=%~-._?#[]"
    netloc = parts.netloc
    if not netloc.isascii():
        userinfo, at, hostport = netloc.rpartition("@")
        host, colon, port = hostport.partition(":") if not hostport.startswith("[") else (hostport, "", "")
        host = host.encode("idna").decode("ascii") if not host.isascii() else host
        netloc = quote(userinfo, safe=safe) + at + host + colon + port
    return urlunsplit((parts.scheme, netloc, quote(parts.path, safe=safe),
                       quote(parts.query, safe=safe), quote(parts.fragment, safe=safe)))


def citation_type(usage: str | None) -> str:
    return CITATION_TYPE.get(usage, "unclassified")


def redact(record: dict) -> dict:
    """The redacted form (SPEC §7): no claim or chunk text, everything else kept."""
    if _is_02(record):
        from .v02 import redact as redact02
        return redact02(record)
    r = copy.deepcopy(record)
    r["redacted"] = True
    for c in r["claims"]:
        c.pop("text", None)
    for c in r["chunks"]:
        c.pop("text", None)
    return r


# --------------------------------------------------------------------------
# Measurement events
# --------------------------------------------------------------------------

def record_ref(record: dict, base_url: str) -> dict:
    return {"record_id": record["record_id"], "ref": base_url + record["record_id"],
            "digest": record_digest(record)}


def _citation_edges(record: dict, cited: dict) -> list[dict]:
    """Evidence edges that bear on one content_cited event.

    An explicit ``evidence.citation_ref`` wins. Otherwise: edges whose chunk has
    the citation's content_hash (or chunk_id), restricted to claims in segments
    the citation points at (excerpt_hash, else output_element_id), if it points."""
    explicit = [e for e in record["evidence"] if e.get("citation_ref") == cited["event_id"]]
    if explicit:
        return explicit
    data = cited.get("data", {})
    chunks = {c["chunk_id"]: c for c in record["chunks"]}
    sources = {s["source_id"]: s for s in record["sources"]}

    def chunk_matches(ch: dict) -> bool:
        if data.get("chunk_id"):
            return ch["chunk_id"] == data["chunk_id"]
        if data.get("content_hash"):
            return ch["content_hash"] == data["content_hash"]
        src = sources.get(ch["source_id"], {})
        return any(src.get(k) is not None and src.get(k) == cited.get(k)
                   for k in ("content_url", "content_id"))

    segs = record["segments"]
    if data.get("excerpt_hash"):
        segs = [s for s in segs if s.get("excerpt_hash") == data["excerpt_hash"]]
    elif cited.get("output_element_id"):
        segs = [s for s in segs if s.get("output_element_id") == cited["output_element_id"]]
    claim_ids = set(data.get("claim_ids") or {c for s in segs for c in s["claim_ids"]})
    return [e for e in record["evidence"]
            if e["claim_id"] in claim_ids and chunk_matches(chunks[e["chunk_id"]])]


def verify_citation(record: dict, cited: dict) -> dict:
    """data for a citation_verified event."""
    edges = _citation_edges(record, cited)
    claimed = cited.get("data", {}).get("usage")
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
                "claim_ids": sorted({e["claim_id"] for e in edges}), "chunk_id": best["chunk_id"]})
    if best.get("usage"):
        out["measured_usage"] = best["usage"]
    return {k: out[k] for k in ("verdict", "claimed_usage", "measured_usage", "stance",
                                "entailment", "claim_ids", "chunk_id") if k in out}


def derive_measurements(record: dict, ref: dict, citations: Iterable[dict] = (),
                        timestamp: str | None = None) -> list[dict]:
    """MAP measurement events for one record (SPEC §11.3).

    ``ref`` is the record reference ({record_id, ref, digest}) of the record as
    served. ``citations`` are the content_cited events of the scored output."""
    ctx = record.get("context", {})
    base = {"map_version": "0.1", "timestamp": timestamp or record["issued_at"], "observer": "scorer",
            **{k: ctx[k] for k in ("session_id", "turn_id", "output_id") if k in ctx},
            "record": ref}
    base.setdefault("output_id", record.get("output", {}).get("output_ref", record["record_id"]))
    rid = record["record_id"]
    events = [{**base, "event_id": f"{rid}.scored", "type": "output_scored",
               "data": {"granularity": record["granularity"],
                        "allocation_method": record["allocation_method"], **record["rollup"]}}]
    citations = list(citations)
    sources = {s["source_id"]: s for s in record["sources"]}
    cited_chunks = {e["chunk_id"] for c in citations for e in _citation_edges(record, c)}
    by_chunk: dict[str, list[dict]] = defaultdict(list)
    for e in record["evidence"]:
        by_chunk[e["chunk_id"]].append(e)
    n_claims = max(record["rollup"]["claim_count"], 1)
    for ch in record["chunks"]:
        edges = by_chunk.get(ch["chunk_id"], [])
        src = sources[ch["source_id"]]
        ident = {k: src[k] for k in ("content_url", "content_id") if k in src}
        if not ident:
            ident = {"content_id": f"map:{rid}:{ch['source_id']}"}
        common = {"chunk_id": ch["chunk_id"], "source_id": ch["source_id"],
                  "content_hash": ch["content_hash"]}
        sup = [e for e in edges if e["stance"] in SUPPORTING and e["contribution"] > 0]
        if sup:
            contribution = _r(sum(e["contribution"] for e in sup))
            events.append({**base, **ident, "event_id": f"{rid}.attributed.{ch['chunk_id']}",
                           "type": "content_attributed",
                           "data": {**common, "claim_ids": sorted({e["claim_id"] for e in sup}),
                                    "max_entailment": max(e["entailment"] for e in sup),
                                    "contribution": contribution,
                                    "share": _r(contribution / n_claims),
                                    "cited": ch["chunk_id"] in cited_chunks}})
        ref_edges = [e for e in edges if e["stance"] == "refutes" and e["entailment"] >= TAU_CONTEST]
        if ref_edges:
            events.append({**base, **ident, "event_id": f"{rid}.contested.{ch['chunk_id']}",
                           "type": "content_contested",
                           "data": {**common, "claim_ids": sorted({e["claim_id"] for e in ref_edges}),
                                    "max_entailment": max(e["entailment"] for e in ref_edges)}})
    for c in citations:
        events.append({**base, "event_id": f"{rid}.verified.{c['event_id']}", "type": "citation_verified",
                       "citation_ref": c["event_id"], "data": verify_citation(record, c)})
    return events


# --------------------------------------------------------------------------
# The view
# --------------------------------------------------------------------------

@dataclass
class ViewOptions:
    agent_id: str | None = None
    record_base_url: str = "https://records.invalid/r/"
    assert_ingestion: bool = False      # records-only: chunks were placed in context by this agent
    default_privacy: str = "minimal"    # when no turn or binding gives a level
    include_tiers: tuple[str, ...] = DEFAULT_TIERS
    conformance_level: str | None = None


@dataclass
class View:
    sessions: list[dict] = field(default_factory=list)          # CT session documents
    records: dict[str, dict] = field(default_factory=dict)      # record_id -> record as served
    measurements: list[dict] = field(default_factory=list)      # MAP measurement events
    report: dict[str, Any] = field(default_factory=dict)

    def findings(self) -> dict:
        return {"report": self.report, "measurements": self.measurements}


def _ingestion_from_records(records: list[dict]) -> list[dict]:
    """Records-only mode: one content_ingested event per chunk (turn scope)."""
    out = []
    for rec in records:
        ctx = rec.get("context", {})
        sources = {s["source_id"]: s for s in rec["sources"]}
        for ch in rec["chunks"]:
            src = sources[ch["source_id"]]
            ident = {k: src[k] for k in ("content_url", "content_id") if k in src}
            ev = {"map_version": "0.1", "event_id": f"{rec['record_id']}.ingested.{ch['chunk_id']}",
                  "type": "content_ingested", "timestamp": src.get("retrieved_at", rec["issued_at"]),
                  "observer": "agent", **ident,
                  **{k: ctx[k] for k in ("session_id", "turn_id") if k in ctx},
                  "data": {"scope": "turn", "tier": src.get("tier", "retrieved"),
                           "chunk_id": ch["chunk_id"], "content_hash": ch["content_hash"],
                           **({"chars": ch["chars"]} if "chars" in ch else {})}}
            if "rights" in src:
                ev["rights"] = src["rights"]
            out.append(ev)
    return out


def _privacy_for(turn_id, turns: dict, record: dict | None, default: str) -> str:
    if turn_id in turns and turns[turn_id].get("privacy_level"):
        return turns[turn_id]["privacy_level"]
    if record:
        level = record.get("bindings", {}).get("ct", {}).get("privacy_level")
        if level:
            return level
    return default


def _evidence_entry(served: dict, base_url: str) -> dict:
    from .v02 import CT_EVIDENCE_SCHEME_02
    scheme = CT_EVIDENCE_SCHEME_02 if _is_02(served) else CT_EVIDENCE_SCHEME
    return {"scheme": scheme, "ref": base_url + served["record_id"],
            "digest": record_digest(served)}


def build_view(events: list[dict], records: list[dict], opts: ViewOptions | None = None) -> View:
    opts = opts or ViewOptions()
    view = View()
    rep: dict[str, Any] = defaultdict(list)
    versions = {r.get("map_version", "0.1") for r in records}
    if len(versions) > 1:
        raise ValueError(f"records of more than one map_version: {sorted(versions)}; export them separately")
    is_02 = versions == {"0.2"}
    events = sorted(events, key=lambda e: e["timestamp"])
    if is_02:
        # 0.2 records state what was in context and what the output cites: events come from them.
        from .v02 import records_to_events
        synth, notes = records_to_events(records, events, opts.include_tiers)
        events = sorted(events + synth, key=lambda e: e["timestamp"])
        for k, v in notes.items():
            rep[k] = v
    elif opts.assert_ingestion:
        events = sorted(events + _ingestion_from_records(records), key=lambda e: e["timestamp"])

    # turn privacy, from turn events (turn_completed wins over turn_started)
    turns: dict[tuple, dict] = {}
    for ev in events:
        if ev["type"] in ("turn_started", "turn_completed") and ev["turn"].get("privacy_level"):
            key = (ev.get("session_id"), ev["turn_id"])
            if ev["type"] == "turn_completed" or key not in turns:
                turns[key] = ev["turn"]

    # serve records: redacted where the paired turn requires it
    rec_by_output: dict[tuple, dict] = {}
    rec_by_turn: dict[tuple, list[dict]] = defaultdict(list)
    for rec in records:
        ctx = ctx_of(rec)
        sid, tid = ctx.get("session_id"), ctx.get("turn_id")
        level = _privacy_for((sid, tid), turns, rec, opts.default_privacy)
        served = rec
        if level in REDACT_AT and not rec.get("redacted"):
            served = redact(rec)
            rep["redacted_records"].append({"record_id": rec["record_id"], "privacy_level": level})
        view.records[rec["record_id"]] = served
        if ctx.get("output_id"):
            rec_by_output[(sid, ctx["output_id"])] = served
        rec_by_turn[(sid, tid)].append(served)

    # measurements (MAP-only; reported, never projected)
    cited_by_output: dict[tuple, list[dict]] = defaultdict(list)
    for ev in events:
        if ev["type"] == "content_cited":
            cited_by_output[(ev.get("session_id"), ev["output_id"])].append(ev)
    for rec in view.records.values():
        ctx = ctx_of(rec)
        cits = cited_by_output.get((ctx.get("session_id"), ctx.get("output_id")), [])
        if is_02:
            from .v02 import derive_findings
            view.measurements += derive_findings(rec, record_ref(rec, opts.record_base_url), citation_type)
        else:
            view.measurements += derive_measurements(rec, record_ref(rec, opts.record_base_url), cits)
    derived = {m["event_id"] for m in view.measurements}
    view.measurements += [e for e in events if e["type"] not in CT_TYPE and e["event_id"] not in derived]

    # project lifecycle events, per session
    sessions: dict[str | None, list[dict]] = defaultdict(list)
    for ev in events:
        if ev["type"] not in CT_TYPE:
            rep["not_projected"].append({"event_id": ev["event_id"], "type": ev["type"],
                                         "reason": "MAP measurement event; carried by the record in data.evidence"})
            continue
        sessions[ev.get("session_id")].append(ev)

    rep["derived_ids"], rep["encoded_urls"] = {}, {}

    def cid(v: str, kind: str) -> str:
        out = ct_uuid(v)
        if out != v:
            rep["derived_ids"].setdefault(kind, {})[v] = out
        return out

    # CT ids for MAP events: bindings.ct.event_id overrides the derived value,
    # and references (citation_ref, presentation_ref) follow the override.
    event_ids: dict[tuple, str] = {}
    for ev in (e for e in events if e["type"] in CT_TYPE):
        override = ev.get("bindings", {}).get("ct", {}).get("event_id")
        event_ids[(ev.get("session_id"), ev["event_id"])] = override or cid(ev["event_id"], "event_id")
    session_ids = {ctx_of(r)["session_id"]: r["bindings"]["ct"]["session_id"] for r in records
                   if r.get("bindings", {}).get("ct", {}).get("session_id") and "session_id" in ctx_of(r)}

    def eid(session, ref: str) -> str:
        return event_ids.get((session, ref)) or cid(ref, "event_id")

    for sid, evs in sessions.items():
        if sid is None:
            rep["skipped"].append({"reason": "events without session_id", "count": len(evs)})
            continue
        ct_events = []
        for ev in evs:
            ct = _project_event(ev, eid, turns, rec_by_output, rec_by_turn, opts, rep)
            if ct is not None:
                ct_events.append(ct)
        if not ct_events:
            continue
        ids = [e["id"] for e in ct_events]
        if len(ids) != len(set(ids)):
            dup = sorted({i for i in ids if ids.count(i) > 1})
            raise ValueError(f"CT event ids collide in session {sid!r}: {dup}; set bindings.ct.event_id")
        types = {e["type"] for e in ct_events}
        level = opts.conformance_level or ("citation" if "content_cited" in types else
                                           "grounding" if "content_grounded" in types else "retrieval")
        doc = {"document_type": "session", "schema_version": CT_SCHEMA_VERSION,
               "conformance_level": level, "session_id": session_ids.get(sid) or cid(sid, "session_id"),
               "agent_id": opts.agent_id, "started_at": ct_events[0]["timestamp"],
               "ended_at": ct_events[-1]["timestamp"], "events": ct_events}
        view.sessions.append(doc)

    rep["findings"] = [{"event_id": m["event_id"], "type": m["type"],
                        **({"citation_ref": m["citation_ref"]} if "citation_ref" in m else {}),
                        **{k: m["data"][k] for k in ("verdict", "chunk_id", "claim_ids", "unit_ids", "method") if k in m["data"]}}
                       for m in view.measurements
                       if (m["type"] == "citation_verified" and m["data"]["verdict"] != "consistent")
                       or (m["type"] == "content_attributed" and not m["data"].get("cited"))
                       or m["type"] == "content_contested"]
    view.report = dict(rep)
    return view


def _project_event(ev, eid, turns, rec_by_output, rec_by_turn, opts, rep) -> dict | None:
    t = ev["type"]
    data = dict(ev.get("data", {}))
    sid = ev.get("session_id")
    ctb = ev.get("bindings", {}).get("ct", {})
    if t == "content_ingested" and data.get("tier", "retrieved") not in opts.include_tiers:
        rep["skipped"].append({"event_id": ev["event_id"], "reason": f"tier {data.get('tier')!r}: "
                               "no content owner to report to"})
        return None
    out: dict[str, Any] = {"id": eid(sid, ev["event_id"]),
                           "type": CT_TYPE[t], "timestamp": ev["timestamp"]}
    for k in ("turn_id", "output_id", "output_element_id", "content_id"):
        if k in ev:
            out[k] = ev[k]
    if "content_url" in ev:
        out["content_url"] = iri_to_uri(ev["content_url"])
        if out["content_url"] != ev["content_url"]:
            rep["encoded_urls"].setdefault(ev["content_url"], out["content_url"])
    if t == "content_retrieved":
        out["source_role"] = ev.get("observer", "agent")
    if ctb.get("content_telemetry_id"):
        out["content_telemetry_id"] = ctb["content_telemetry_id"]
    for k in ("license_ref", "terms_ref"):
        if k in ev.get("rights", {}):
            out[k] = ev["rights"][k]

    evidence_from: list[dict] = []
    if t == "content_ingested":
        ct_data = {"scope": data["scope"]}
        for m, c in (("cached", "cached"), ("provenance", "provenance"), ("chars", "chars_ingested"),
                     ("tokens", "tokens_ingested"), ("content_version", "content_version"),
                     ("content_last_modified", "content_last_modified"),
                     ("content_hash", "content_hash"), ("media_type", "media_type")):
            if m in data:
                ct_data[c] = data[m]
        h = data.get("content_hash")
        pairing = {"agent_fetched": False, "agent_cached": True}.get(data.get("provenance"))
        if pairing is not None and data.get("cached") is not pairing:
            ct_data.pop("provenance")
            rep["dropped_fields"].append({"event_id": ev["event_id"], "fields": ["provenance"],
                                          "reason": f"CT §6.4: {data['provenance']} requires cached {str(pairing).lower()}"})
        cands = (rec_by_turn.get((sid, ev.get("turn_id")), []) if data["scope"] == "turn" or ev.get("turn_id")
                 else [r for (s, _), rs in rec_by_turn.items() if s == sid for r in rs])
        evidence_from = [r for r in cands if h and any(c["content_hash"] == h for c in r.get("chunks") or [])]
    elif t == "content_cited":
        ct_data = {"citation_type": citation_type(data.get("usage"))}
        for k in ("position", "content_hash", "excerpt_hash", "excerpt_chars", "excerpt_tokens", "media_type"):
            if k in data:
                ct_data[k] = data[k]
        if "url_verified" in ctb:
            ct_data["url_verified"] = ctb["url_verified"]
        rec = rec_by_output.get((sid, ev["output_id"]))
        evidence_from = [rec] if rec else []
    elif t == "content_presented":
        ct_data = {k: data[k] for k in ("presentation_kind", "presentation_type", "media_type") if k in data}
        if "citation_ref" in ev:
            out["citation_id"] = eid(sid, ev["citation_ref"])
    elif t == "content_engaged":
        ct_data = {k: data[k] for k in ("engagement_type",) if k in data}
        out["presentation_id"] = eid(sid, ev["presentation_ref"])
        if ctb.get("ctx_token"):
            out["ctx_token"] = ctb["ctx_token"]
    elif t == "content_retrieved":
        # MAP retrieval data uses CT 1.0 §6.1–6.3 field names unchanged
        ct_data = {k: v for k, v in data.items() if k not in CT_PROHIBITED_DATA}
        if len(ct_data) != len(data):
            rep["dropped_fields"].append({"event_id": ev["event_id"], "fields": sorted(set(data) - set(ct_data))})
    else:  # turn events
        ct_data = None
        paired = rec_by_turn.get((sid, ev["turn_id"]), [])
        level = _privacy_for((sid, ev["turn_id"]), turns, paired[0] if paired else None, opts.default_privacy)
        turn = {k: v for k, v in ev["turn"].items() if v is not None and k in CT_TURN_FIELDS}
        turn["privacy_level"] = level
        if "model" in ev:
            turn["model_id"] = ev["model"]["id"]
        dropped = sorted(k for k in turn if k in PRIVACY_FORBIDDEN[level])
        for k in dropped:
            turn.pop(k)
        if dropped:
            rep["privacy_dropped"].append({"event_id": ev["event_id"], "privacy_level": level,
                                           "fields": dropped})
        out["turn"] = turn

    if evidence_from:
        ct_data["evidence"] = [_evidence_entry(r, opts.record_base_url) for r in evidence_from]
    if ct_data is not None:
        out["data"] = ct_data
    return out
