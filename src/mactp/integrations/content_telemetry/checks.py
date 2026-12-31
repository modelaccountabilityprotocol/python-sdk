"""Input checks for this integration: MAP 0.1 records, MAP events and CT evidence entries, against the schemas in
``binding/schemas/0.1`` (moved here from map-validate on Dec 30, 2026, when MAP 0.1 left the map repository), and
MAP 0.2 records with map-validate when it is installed, else with mactp's pinned 0.2 schema.

Finding codes are the ones map-validate 0.1 used (MAP 0.1 §8), so older reports stay comparable. Needs
``jsonschema`` (``pip install 'mactp[ct]'``).
"""
from __future__ import annotations

import copy
import json
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Iterable

try:
    from jsonschema import Draft202012Validator, FormatChecker
    from referencing import Registry, Resource
except ImportError as exc:  # pragma: no cover
    raise ImportError("the Content Telemetry input checks need jsonschema: pip install 'mactp[ct]'") from exc

from . import alloc


def sha256_text(text: str) -> str:
    import hashlib
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()

SUPPORTED_VERSIONS = ("0.1", "0.2")
KINDS = {
    "record": "record.schema.json",
    "event": "event.schema.json",
    "claim-ref": "claim-ref.schema.json",
    "ct-evidence": "bindings/ct/evidence-entry.schema.json",
}
# Binding member schemas (MAP 0.1 §12): binding name -> schema file. The member
# on a record, source, evidence edge or event is validated against
# $defs/{record,source,evidence,event} of that file.
BINDINGS = {"ct": "bindings/ct/members.schema.json"}
LIFECYCLE_TYPES = ("content_retrieved", "content_ingested", "content_cited", "content_presented",
                   "content_engaged", "turn_started", "turn_completed")
MEASUREMENT_TYPES = ("output_scored", "content_attributed", "content_contested", "citation_verified")


@dataclass
class Finding:
    code: str
    path: str
    message: str

    def __str__(self) -> str:
        return f"{self.code} at {self.path or '/'}: {self.message}"


def _schema_dir(version: str = "0.1") -> Path:
    try:
        p = resources.files("mactp.integrations.content_telemetry") / "binding" / "schemas" / version
        if p.is_dir():
            return Path(str(p))
    except (ModuleNotFoundError, FileNotFoundError):
        pass
    return Path(__file__).resolve().parent / "binding" / "schemas" / version


def load_schema(kind: str, version: str = "0.1") -> dict:
    return json.loads((_schema_dir(version) / KINDS[kind]).read_text("utf-8"))


_REGISTRIES: dict[str, Registry] = {}


def registry(version: str = "0.1") -> Registry:
    """All schemas of a version, so cross-file $refs (event -> record) resolve."""
    if version not in _REGISTRIES:
        reg = Registry()
        for path in sorted(_schema_dir(version).rglob("*.schema.json")):
            schema = json.loads(path.read_text("utf-8"))
            reg = reg.with_resource(schema["$id"], Resource.from_contents(schema))
        _REGISTRIES[version] = reg
    return _REGISTRIES[version]


def _validator(schema: dict, version: str) -> Draft202012Validator:
    return Draft202012Validator(schema, registry=registry(version), format_checker=FormatChecker())


def detect_kind(doc: dict) -> str:
    if doc.get("type") == "map_claim_ref":
        return "claim-ref"
    if "event_id" in doc and "type" in doc:
        return "event"
    if "scheme" in doc and "ref" in doc:
        return "ct-evidence"
    return "record"


def _errors(v: Draft202012Validator, doc, code: str, prefix: str = "") -> list[Finding]:
    out = []
    for err in sorted(v.iter_errors(doc), key=lambda e: list(e.absolute_path)):
        path = prefix + "/" + "/".join(str(p) for p in err.absolute_path)
        out.append(Finding(code, path.rstrip("/") or "/", err.message[:300]))
    return out


def schema_findings(doc: dict, kind: str, version: str) -> list[Finding]:
    return _errors(_validator(load_schema(kind, version), version), doc, "MAP-SCHEMA")


def binding_findings(doc: dict, kind: str, version: str) -> list[Finding]:
    """Validate known bindings.* members. Unknown bindings are ignored (MAP 0.1 §12)."""
    targets: list[tuple[str, str, dict]] = []  # (pointer, member kind, host object)
    if kind == "record":
        targets.append(("", "record", doc))
        targets += [(f"/sources/{i}", "source", s) for i, s in enumerate(doc.get("sources", []))]
        targets += [(f"/evidence/{i}", "evidence", e) for i, e in enumerate(doc.get("evidence", []))]
    elif kind == "event":
        targets.append(("", "event", doc))
    out = []
    for name, file in BINDINGS.items():
        schema_id = json.loads((_schema_dir(version) / file).read_text("utf-8"))["$id"]
        for ptr, member, host in targets:
            if name in host.get("bindings", {}):
                v = _validator({"$ref": f"{schema_id}#/$defs/{member}"}, version)
                out += _errors(v, host["bindings"][name], "MAP-BINDING", f"{ptr}/bindings/{name}")
    return out


def _dups(items: Iterable[dict], key: str, coll: str) -> list[Finding]:
    seen, out = set(), []
    for i, it in enumerate(items):
        k = it.get(key)
        if k in seen:
            out.append(Finding("MAP-ID-DUP", f"/{coll}/{i}/{key}", f"duplicate {key} {k!r}"))
        seen.add(k)
    return out


def semantic_findings(rec: dict) -> list[Finding]:
    f: list[Finding] = []
    f += _dups(rec["segments"], "segment_id", "segments")
    f += _dups(rec["claims"], "claim_id", "claims")
    f += _dups(rec["sources"], "source_id", "sources")
    f += _dups(rec["chunks"], "chunk_id", "chunks")
    segs = {s["segment_id"]: s for s in rec["segments"]}
    claims = {c["claim_id"]: c for c in rec["claims"]}
    sources = {s["source_id"] for s in rec["sources"]}
    chunks = {c["chunk_id"]: c for c in rec["chunks"]}

    # offsets
    prev_end = -1
    for i, s in enumerate(rec["segments"]):
        if s["start"] >= s["end"]:
            f.append(Finding("MAP-OFFSET", f"/segments/{i}", "start must be < end"))
        if s["start"] < prev_end:
            f.append(Finding("MAP-OFFSET", f"/segments/{i}", "segments must be ordered and non-overlapping"))
        prev_end = s["end"]
        out_chars = rec.get("output", {}).get("chars")
        if out_chars is not None and s["end"] > out_chars:
            f.append(Finding("MAP-OFFSET", f"/segments/{i}/end", "segment ends past output.chars"))
    for i, ch in enumerate(rec["chunks"]):
        loc = ch.get("locator")
        if loc and loc["start_char"] >= loc["end_char"]:
            f.append(Finding("MAP-OFFSET", f"/chunks/{i}/locator", "start_char must be < end_char"))

    # references and segment/claim consistency
    for i, s in enumerate(rec["segments"]):
        for cid in s["claim_ids"]:
            if cid not in claims:
                f.append(Finding("MAP-REF-DANGLING", f"/segments/{i}/claim_ids", f"unknown claim {cid!r}"))
    for i, c in enumerate(rec["claims"]):
        anchored = set()
        for j, a in enumerate(c["anchors"]):
            p = f"/claims/{i}/anchors/{j}"
            seg = segs.get(a["segment_id"])
            if seg is None:
                f.append(Finding("MAP-REF-DANGLING", p, f"unknown segment {a['segment_id']!r}"))
                continue
            anchored.add(a["segment_id"])
            if not (seg["start"] <= a["start"] < a["end"] <= seg["end"]):
                f.append(Finding("MAP-OFFSET", p, "anchor must lie inside its segment with start < end"))
        listed = {sid for sid, s in segs.items() if c["claim_id"] in s["claim_ids"]}
        if anchored != listed:
            f.append(Finding("MAP-SEGMENT-CLAIMS", f"/claims/{i}",
                             f"anchored in {sorted(anchored)} but listed by {sorted(listed)}"))
        if "text" in c and sha256_text(c["text"]) != c["claim_hash"]:
            f.append(Finding("MAP-HASH", f"/claims/{i}/claim_hash", "claim_hash != sha256(text)"))
    for i, ch in enumerate(rec["chunks"]):
        if ch["source_id"] not in sources:
            f.append(Finding("MAP-REF-DANGLING", f"/chunks/{i}/source_id", f"unknown source {ch['source_id']!r}"))
        if "text" in ch:
            if sha256_text(ch["text"]) != ch["content_hash"]:
                f.append(Finding("MAP-HASH", f"/chunks/{i}/content_hash", "content_hash != sha256(text)"))
            if "chars" in ch and ch["chars"] != len(ch["text"]):
                f.append(Finding("MAP-OFFSET", f"/chunks/{i}/chars", "chars != code-point length of text"))
    pairs = set()
    for i, e in enumerate(rec["evidence"]):
        p = f"/evidence/{i}"
        if e["claim_id"] not in claims:
            f.append(Finding("MAP-REF-DANGLING", p, f"unknown claim {e['claim_id']!r}"))
        if e["chunk_id"] not in chunks:
            f.append(Finding("MAP-REF-DANGLING", p, f"unknown chunk {e['chunk_id']!r}"))
        if (e["claim_id"], e["chunk_id"]) in pairs:
            f.append(Finding("MAP-ID-DUP", p, "more than one edge for the same (claim, chunk)"))
        pairs.add((e["claim_id"], e["chunk_id"]))
        if e["stance"] not in alloc.SUPPORTING and e["contribution"] > 0:
            f.append(Finding("MAP-ALLOC-NONSUPPORT", f"{p}/contribution",
                             f"stance {e['stance']!r} must have contribution 0"))
    # Binding rule (bindings/content-telemetry): redacting when not required is
    # allowed; failing to redact when the paired CT turn requires it is not.
    ct_privacy = rec.get("bindings", {}).get("ct", {}).get("privacy_level")
    if not rec.get("redacted") and ct_privacy in ("minimal", "intent"):
        if any("text" in c for c in rec["claims"]) or any("text" in c for c in rec["chunks"]):
            f.append(Finding("MAP-CT-PRIVACY", "/bindings/ct/privacy_level",
                             f"paired CT turn is {ct_privacy}: use the redacted form"))

    # allocation sums (method-independent)
    sums: dict[str, float] = {}
    for e in rec["evidence"]:
        sums[e["claim_id"]] = sums.get(e["claim_id"], 0.0) + e["contribution"]
    for i, c in enumerate(rec["claims"]):
        s = sums.get(c["claim_id"], 0.0)
        if s > 1 + alloc.TOLERANCE:
            f.append(Finding("MAP-ALLOC-SUM", f"/claims/{i}", f"contributions sum to {s:.4f} > 1"))
        if abs(s + c["unattributed"] - 1) > alloc.TOLERANCE:
            f.append(Finding("MAP-ALLOC-SUM", f"/claims/{i}/unattributed",
                             f"unattributed {c['unattributed']} != 1 - sum(contribution) {1 - s:.4f}"))

    if any(x.code == "MAP-REF-DANGLING" for x in f):
        return f  # recomputation would be meaningless
    if rec["allocation_method"] == alloc.METHOD:
        f += _rollup_findings(rec)
    return f


def _cmp(f: list[Finding], path: str, got, want) -> None:
    if isinstance(want, bool) or isinstance(want, int) and not isinstance(want, float):
        if got != want:
            f.append(Finding("MAP-ROLLUP", path, f"expected {want!r}, found {got!r}"))
    elif isinstance(want, dict):
        if (got or {}) != want:
            f.append(Finding("MAP-ROLLUP", path, f"expected {want!r}, found {got!r}"))
    elif abs(got - want) > alloc.TOLERANCE:
        f.append(Finding("MAP-ROLLUP", path, f"expected {want}, found {got}"))


def _rollup_findings(rec: dict) -> list[Finding]:
    f: list[Finding] = []
    want = alloc.compute(copy.deepcopy(rec))
    for i, (g, w) in enumerate(zip(rec["evidence"], want["evidence"])):
        _cmp(f, f"/evidence/{i}/contribution", g["contribution"], w["contribution"])
    for i, (g, w) in enumerate(zip(rec["claims"], want["claims"])):
        for k in ("support", "unattributed", "contested"):
            _cmp(f, f"/claims/{i}/{k}", g[k], w[k])
        if "stance_summary" in g:
            have = {k: v for k, v in g["stance_summary"].items() if v}
            _cmp(f, f"/claims/{i}/stance_summary", have, w["stance_summary"])
    for i, (g, w) in enumerate(zip(rec["segments"], want["segments"])):
        for k in ("support", "unsupported_fraction", "contested_fraction"):
            _cmp(f, f"/segments/{i}/{k}", g[k], w[k])
    for k, v in want["rollup"].items():
        _cmp(f, f"/rollup/{k}", rec["rollup"][k], v)
    return f


def validate(doc: dict, kind: str | None = None) -> list[Finding]:
    kind = kind or detect_kind(doc)
    version = doc.get("map_version", "0.1") if isinstance(doc, dict) else "0.1"
    if version not in SUPPORTED_VERSIONS:
        return [Finding("MAP-VERSION", "/map_version", f"unsupported map_version {version!r}; "
                        f"this validator knows {', '.join(SUPPORTED_VERSIONS)}")]
    if version == "0.2":
        if kind != "record":
            return [Finding("MAP-VERSION", "/map_version", f"0.2 defines records and mandates, not {kind}")]
        return _findings_02(doc)
    f = schema_findings(doc, kind, version)
    if kind == "claim-ref" and not f and doc["start_index"] >= doc["end_index"]:
        f.append(Finding("MAP-OFFSET", "/", "start_index must be < end_index"))
    if kind in ("record", "event") and not f:
        f += binding_findings(doc, kind, version)
    if kind == "record" and not f:
        f += semantic_findings(doc)
    return f


def validate_stream(events: list[dict]) -> list[Finding]:
    """Validate a list of MAP events: each event, then stream rules (MAP 0.1 §11.4):
    event_id unique per session, and citation_ref / presentation_ref resolve to
    an event of the right type in the same session."""
    f: list[Finding] = []
    for i, ev in enumerate(events):
        f += [Finding(x.code, f"/{i}{x.path if x.path != '/' else ''}", x.message)
              for x in validate(ev, "event")]
    if f:
        return f
    by_id: dict[tuple, dict] = {}
    for i, ev in enumerate(events):
        key = (ev.get("session_id"), ev["event_id"])
        if key in by_id:
            f.append(Finding("MAP-ID-DUP", f"/{i}/event_id", f"duplicate event_id {ev['event_id']!r}"))
        by_id[key] = ev
    want = {"citation_ref": "content_cited", "presentation_ref": "content_presented"}
    for i, ev in enumerate(events):
        for field, typ in want.items():
            ref = ev.get(field)
            if ref is None:
                continue
            target = by_id.get((ev.get("session_id"), ref))
            if target is None or target["type"] != typ:
                f.append(Finding("MAP-REF-DANGLING", f"/{i}/{field}",
                                 f"{field} {ref!r} does not name a {typ} event in this session"))
            elif ev["type"] in ("content_presented", "content_engaged") and any(
                    ev.get(k) is not None and target.get(k) is not None and ev[k] != target[k]
                    for k in ("content_url", "content_id")):
                f.append(Finding("MAP-REF-CONTENT", f"/{i}/{field}",
                                 f"{field} {ref!r} names an event about different content"))
    return f


def _findings_02(rec: dict) -> list[Finding]:
    """A MAP 0.2 record: map-validate's checks when installed, else mactp's pinned 0.2 schema."""
    try:
        from map_validate import v02
    except ImportError:
        from ...shared.schema import schema_errors
        return [Finding("MAP-SCHEMA", e.split(":", 1)[0] or "/", e.split(":", 1)[-1].strip()) for e in schema_errors(rec)]
    return [Finding(f.code, f.path, f.message) for f in v02.record_findings(rec)]


__all__ = ["Finding", "validate", "validate_stream"]
