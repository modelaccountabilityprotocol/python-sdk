"""Reference math for allocation method ``proportional-entailment/v0`` (MAP 0.1 §5), copied from map-validate
0.1 on Dec 30, 2026: the 0.1 records this integration reads are checked with it.

Everything here is deterministic and dependency-free so that SDKs in other
languages can port it line by line. Values are compared with ``TOLERANCE``.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any

METHOD = "proportional-entailment/v0"
TAU_SUPPORT = 0.5   # claim.support below this (and not contested) => unsupported
TAU_CONTEST = 0.5   # any refuting edge at or above this => contested
SUPPORTING = ("supports", "qualifies")
STANCES = ("supports", "refutes", "qualifies", "mentions", "insufficient")
TOLERANCE = 1e-3
PRECISION = 4


def r(x: float) -> float:
    return round(x + 0.0, PRECISION)


def _groups(edges: list[dict], chunk_hash: dict[str, str]) -> dict[tuple[str, str], list[dict]]:
    """Group a claim's edges by (stance, chunk content_hash): near-identical
    syndicated chunks share one allocation instead of each claiming it."""
    g: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for e in edges:
        g[(e["stance"], chunk_hash.get(e["chunk_id"], e["chunk_id"]))].append(e)
    return g


def score_claim(edges: list[dict], chunk_hash: dict[str, str]) -> dict[str, Any]:
    """Return claim-level values and per-edge contribution (keyed by id(edge))."""
    groups = _groups(edges, chunk_hash)
    sup = {k: max(e["entailment"] for e in v) for k, v in groups.items() if k[0] in SUPPORTING}
    ref = [max(e["entailment"] for e in v) for k, v in groups.items() if k[0] == "refutes"]
    s_max = max(sup.values(), default=0.0)
    r_max = max(ref, default=0.0)
    support = max(0.0, s_max - r_max)
    contested = r_max >= TAU_CONTEST
    total = sum(sup.values())
    contrib: dict[int, float] = {id(e): 0.0 for e in edges}
    if total > 0 and support > 0:
        for k, w in sup.items():
            share = support * w / total
            members = groups[k]
            for e in members:
                contrib[id(e)] = share / len(members)
    summary = {s: 0 for s in STANCES}
    for e in edges:
        summary[e["stance"]] += 1
    return {
        "support": support,
        "unattributed": 1.0 - support,
        "contested": contested,
        "stance_summary": {k: v for k, v in summary.items() if v},
        "contribution": contrib,
    }


def score_segment(claims: list[dict]) -> dict[str, float]:
    n = len(claims)
    if n == 0:
        return {"support": 0.0, "unsupported_fraction": 0.0, "contested_fraction": 0.0}
    contested = sum(1 for c in claims if c["contested"])
    unsupported = sum(1 for c in claims if not c["contested"] and c["support"] < TAU_SUPPORT)
    return {
        "support": sum(c["support"] for c in claims) / n,
        "unsupported_fraction": unsupported / n,
        "contested_fraction": contested / n,
    }


def score_record(segments: list[dict], n_claims: int, n_sources: int) -> dict[str, Any]:
    weighted = [s for s in segments if s["claim_ids"]]
    wsum = sum(s["end"] - s["start"] for s in weighted)
    out: dict[str, Any] = {}
    for f in ("support", "unsupported_fraction", "contested_fraction"):
        out[f] = (sum((s["end"] - s["start"]) * s[f] for s in weighted) / wsum) if wsum else 0.0
    out["claim_count"] = n_claims
    out["source_count"] = n_sources
    return out


def compute(record: dict) -> dict:
    """Fill every derived field of ``record`` in place (claims, evidence
    contributions, segments, rollup) and return it. Used by builders and by
    the validator, which compares a recomputed copy against the original."""
    chunk_hash = {c["chunk_id"]: c["content_hash"] for c in record["chunks"]}
    by_claim: dict[str, list[dict]] = defaultdict(list)
    for e in record["evidence"]:
        by_claim[e["claim_id"]].append(e)
    claims = {c["claim_id"]: c for c in record["claims"]}
    for cid, c in claims.items():
        res = score_claim(by_claim.get(cid, []), chunk_hash)
        c["support"] = r(res["support"])
        c["unattributed"] = r(res["unattributed"])
        c["contested"] = res["contested"]
        c["stance_summary"] = res["stance_summary"]
        for e in by_claim.get(cid, []):
            e["contribution"] = r(res["contribution"][id(e)])
    for s in record["segments"]:
        vals = score_segment([claims[i] for i in s["claim_ids"] if i in claims])
        s.update({k: r(v) for k, v in vals.items()})
    roll = score_record(record["segments"], len(record["claims"]), len(record["sources"]))
    record["rollup"] = {k: (r(v) if isinstance(v, float) else v) for k, v in roll.items()}
    return record
