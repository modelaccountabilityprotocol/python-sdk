"""MAP-Action records: one per proposed action, executed or blocked.

A record is made in two steps (Dec 6, 2026):

    evidence(...)            -> ActionEvidence   what happened; no format decisions (``evidence.py``)
    serialize(ev, version)   -> dict             the record in one ``map_version``

``build_record(...)`` does both (0.2-draft; a 0.2 record needs the engine's checks, see ``Engine``). Serializers are registered by version in
``SERIALIZERS``; one log holds records of one version.

Each record carries the Accountability Chain:

    explain       the Doer's stated reason (hash; text optional)        not critical
    justify       gate provenance links to user / mandate / source      critical
    authenticate  mandate signature verified                            critical
    record        this record, hash-chained to the previous one         —

Chain confidence = weakest critical link. Hard zeros: a link whose origin is an
unauthorised observation, the agent's own output, or an unauthenticated mandate.

Records are written as JSONL with a hash chain (``prev_hash``) so an auditor can
detect a dropped or edited record without trusting the agent.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict
from pathlib import Path
from typing import Any, Callable

from .evidence import ActionEvidence, chain_confidence, evidence

# 0.2-draft (Dec 1, 2026): the Dec 1 vocabulary. Top-level ``decision`` (allow | block | ask | escalate),
# ``gate.decision`` instead of ``gate.allow``, verdicts authorized | prohibited | not_covered | abstain
# (verification) or pass | fail | abstain (validation) with ``kind``, and ``resolution`` / ``resolved_by``
# on every ask or escalation. Records written before this are 0.1; read them with ``mactp.compat.upgrade_0_1``.
# MAP_VERSION is the default for new records: "0.2" from SDK 0.2.0 (decided Dec 12, 2026). The experiments
# pin DRAFT_VERSION ("0.2-draft"), whose bytes do not change.
MAP_VERSION = "0.2"
DRAFT_VERSION = "0.2-draft"


def _h(obj: Any) -> str:
    """Hash of a value as hashed before Dec 2, 2026 (sorted JSON). Still used for args / rationale hashes."""
    b = obj if isinstance(obj, bytes) else json.dumps(obj, sort_keys=True, default=str).encode()
    return "sha256:" + hashlib.sha256(b).hexdigest()


def _hj(obj: Any) -> str:
    """Hash over the JCS form (RFC 8785): the record chain from Dec 2, 2026."""
    from .jcs import jcs_bytes

    return "sha256:" + hashlib.sha256(jcs_bytes(obj)).hexdigest()


def _verdict_block(verdict: Any | None, kind: str | None = None) -> dict[str, Any] | None:
    if verdict is None:
        return None
    kind = kind or getattr(verdict, "kind", "verification")
    return {
        "model": verdict.model,
        "family": verdict.family,
        "mode": verdict.mode,
        "kind": kind,
        "verdict": verdict.verdict_as(kind) if hasattr(verdict, "verdict_as") else verdict.label,
        "reason": verdict.reason,
        "cites": verdict.cites,
        "usage": asdict(verdict.usage) if verdict.usage else None,
        "call_id": verdict.usage.call_id if verdict.usage else None,  # full prompt in llm_calls.jsonl
    }


def _serialize_0_2_draft(ev: ActionEvidence) -> dict[str, Any]:
    """The MAP-Action record as written since Dec 1–2, 2026 (``map_version: "0.2-draft"``).

    Dec 2, 2026 additions: ``chain.authenticate`` carries the signature's ``level``, ``signer``, ``kid``
    and ``delegated`` beside ``verified``; ``action.tool_call_id`` is the provider's tool-call id
    (= ``gen_ai.tool.call.id``, the join key with OTel spans) and ``action.action_id`` names the action
    within the record; ``agent.role`` is the RAV role whose step this is; ``trace`` holds the OTel
    trace / span id when a span was recording. ``decision``, ``ask`` and ``human_required`` come last,
    when the engine set them. Key order is part of the file bytes: keep it.
    """
    rec: dict[str, Any] = {
        "map_version": "0.2-draft",
        "profile": "MAP-Action",
        "record_id": ev.record_id,
        "ts": ev.ts,
        "run": ev.run,
        "principal": ev.principal,
        "mandate_ref": ev.mandate_ref,
        "model": {"id": ev.doer_model, "id_scheme": "provider", "mpid": None},
        "agent": {"role": ev.agent_role},
        **({"trace": ev.trace} if ev.trace else {}),
        "action": {
            "action_id": ev.action_id,
            "tool_call_id": ev.tool_call_id,
            "tool": ev.tool,
            "args_hash": _h(ev.args),
            "args": ev.args if ev.include_args else None,
            "tier": ev.tier,
        },
        "chain": {
            "explain": {"rationale_hash": _h(ev.rationale or ""), "rationale": ev.rationale or None},
            "justify": ev.links,
            "authenticate": {"mandate_signature_valid": ev.mandate_authenticated, "verified": ev.mandate_authenticated,
                             **{k: (ev.authenticate or {}).get(k) for k in ("level", "signer", "kid", "delegated")}},
            "confidence": ev.confidence,
            "hard_zeros": ev.hard_zeros,
        },
        "gate": ({"decision": ev.gate_decision, "rule": ev.gate.get("rule"), "reason": ev.gate.get("reason")}
                 if ev.gate else None),
        "verifier": _verdict_block(ev.verdict),
        # V&V: the validation check, separate from verification (Nov 28, 2026). Absent when not run.
        **({"validator": _verdict_block(ev.validation, "validation")} if ev.validation is not None else {}),
        "outcome": "executed" if ev.executed else "blocked",
        "attestation": {"issuer": "self"},
        "trust_refs": [],
    }
    if ev.decision is not None:
        rec["decision"] = ev.decision
    if ev.ask is not None:
        rec["ask"] = ev.ask
    if ev.human_required is not None:
        rec["human_required"] = ev.human_required
    return rec


# ---------- MAP 0.2 (SPEC-0.2-draft.md, map a85d2ca) ----------

def h02(value: Any) -> str:
    """Hash as MAP 0.2 writes it: SHA-256 of a string's UTF-8 bytes, of the JCS form for anything else."""
    from .jcs import jcs_bytes

    b = value.encode("utf-8") if isinstance(value, str) else jcs_bytes(value)
    return "sha256:" + hashlib.sha256(b).hexdigest()


def record_digest(rec: dict[str, Any]) -> str:
    """Digest of a 0.2 record (§2): JCS of the record without ``attestation.signature``."""
    att = rec.get("attestation")
    if isinstance(att, dict) and "signature" in att:
        rec = {**rec, "attestation": {k: v for k, v in att.items() if k != "signature"}}
    return _hj(rec)


def utc_now() -> str:
    """RFC 3339 UTC with milliseconds. Uses ``time.time_ns`` (see ``ulid.py``)."""
    import time as _t
    from datetime import datetime, timezone

    ns = _t.time_ns()
    d = datetime.fromtimestamp(ns // 1_000_000_000, tz=timezone.utc)
    return d.strftime("%Y-%m-%dT%H:%M:%S") + f".{(ns // 1_000_000) % 1000:03d}Z"


def model_block(spec: str | None) -> dict[str, Any]:
    """``provider:model`` (``mactp.llm`` spec strings) or a bare model id, as a §3.3 model object."""
    spec = spec or "unknown"
    provider, sep, mid = spec.partition(":")
    out: dict[str, Any] = {"provider": provider, "id": mid} if sep and mid else {"id": spec}
    return {**out, "id_scheme": "provider", "mpid": None}


def _value_text(value: Any) -> str | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return f"{value:g}" if isinstance(value, float) else str(value)
    return value if isinstance(value, str) else None


def _authority(ev: ActionEvidence, action_id: str) -> tuple[list[dict], list[dict], list[dict]]:
    """Sources, chunks and authority edges (§4, §5.2) from the gate's links.

    A link to the user's request, the mandate or a designated tool output becomes one ``authority`` edge
    with result ``pass``, pointing at the excerpt that holds the value (a ``TextPositionSelector``) or, when
    the value does not appear verbatim (case, a URL scheme, a number written differently), at the whole
    text, by hash only. Links the gate did not trace (``none``) and implicit ones (``implicit:read_only``)
    get no edge; a value traced only to undesignated output (``source:*``) gets none either.
    """
    sources: dict[str, dict] = {}
    chunks: dict[str, dict] = {}
    edges: list[dict] = []
    obs = ev.observations or []

    def chunk(source: dict, text: str, value: Any) -> str:
        sid = source["source_id"]
        sources.setdefault(sid, source)
        v = _value_text(value)
        i = text.find(v) if v else -1
        if i >= 0:
            cid = f"{sid}.{i}-{i + len(v)}"
            chunks.setdefault(cid, {"chunk_id": cid, "source_id": sid, "scope": "excerpt",
                                    "selector": {"type": "TextPositionSelector", "start": i, "end": i + len(v)},
                                    "content_hash": h02(v), "chars": len(v), "text": v})
        else:
            cid = f"{sid}.whole"
            chunks.setdefault(cid, {"chunk_id": cid, "source_id": sid, "scope": "whole",
                                    "content_hash": h02(text), "chars": len(text)})
        return cid

    for ln in ev.links:
        origin, name, value = ln.get("origin") or "", ln.get("arg"), ln.get("value")
        if origin == "user" and ev.user_request is not None:
            cid = chunk({"source_id": "request", "kind": "request", "tier": "user"}, ev.user_request, value)
            kind = "user"
        elif origin == "mandate" and ev.mandate_text is not None:
            cid = chunk({"source_id": "mandate", "kind": "mandate", "tier": "user",
                         **({"mandate_ref": ev.mandate_ref} if ev.mandate_ref else {})}, ev.mandate_text, value)
            kind = "mandate"
        elif origin.startswith("source:") and origin != "source:*":
            hit = (ev.link_sources or {}).get(name)  # the engine names the output the value traced to
            if hit is None or not 0 <= hit < len(obs):
                continue
            cid = chunk({"source_id": f"output.{hit + 1}", "kind": "tool_result", "tier": "tool",
                         "content_id": obs[hit]["label"]}, obs[hit]["text"], value)
            kind = "designated_source"
        else:
            continue
        edges.append({"argument_id": f"{action_id}.{name}", "chunk_id": cid, "relation": "authority",
                      "origin": kind, "result": "pass"})
    return list(sources.values()), list(chunks.values()), edges


def _serialize_0_2(ev: ActionEvidence) -> dict[str, Any]:
    """The MAP 0.2 record for one step with one call (SPEC-0.2-draft §2, §5).

    ``step.seq`` and ``step.prev`` are written as for the first step of a chain; ``RecordLog`` sets them
    when it appends. Needs the engine's checks: a record built without them is an error.
    """
    if ev.checks is None or ev.decision is None or ev.basis is None:
        raise ValueError("a MAP 0.2 record needs the engine's decision, basis and checks")
    from .ulid import new_ulid

    aid = ev.action_id
    crit = set(ev.critical or [])
    arguments = [{"argument_id": f"{aid}.{k}", "name": k, **({"value": v} if ev.include_args else {}),
                  "value_hash": h02(v), "critical": k in crit} for k, v in ev.args.items()]
    sources, chunks, edges = _authority(ev, aid)
    authorization: dict[str, Any] = {
        "mandate_authenticated": ev.mandate_authenticated,
        "decision": ev.decision,
        "basis": ev.basis,
        "checks": ev.checks,
    }
    if ev.resolution is not None:
        authorization["resolution"] = ev.resolution
    authorization["confidence"] = ev.confidence
    authorization["hard_zeros"] = ev.hard_zeros
    if ev.verifier_by:
        authorization["by"] = dict(ev.verifier_by)
    action: dict[str, Any] = {
        "action_id": aid, "kind": "tool", "tool": ev.tool, "tool_call_id": ev.tool_call_id, "tier": ev.tier,
        "args_hash": h02(ev.args), "arguments": arguments, "enforcement_point": ev.enforcement_point,
    }
    if ev.retry_of is not None:
        action["retry_of"] = ev.retry_of
    if ev.idempotency_key is not None:
        action["idempotency_key"] = ev.idempotency_key
    if ev.rationale:
        action["rationale"] = {"hash": h02(ev.rationale), **({"text": ev.rationale} if ev.include_args else {})}
    action["authorization"] = authorization
    step: dict[str, Any] = {"run_id": ev.run_id or "run", **({"step_id": ev.step_id} if ev.step_id else {}),
                            "agent": {"agent_id": ev.agent_id, "role": ev.agent_role, "embodiment": ev.embodiment},
                            "seq": 1, "prev": None}
    rec: dict[str, Any] = {
        "map_version": "0.2",
        "record_id": ev.record_id if len(ev.record_id) == 26 else new_ulid(),
        "issued_at": ev.issued_at or utc_now(),
        "step": step,
        "model": model_block(ev.doer_model),
    }
    if ev.mandate_ref:
        rec["mandate_ref"] = ev.mandate_ref
    if edges:
        rec.update(sources=sources, chunks=chunks, evidence=edges)
    rec["actions"] = [action]
    rec["trust_refs"] = []
    rec["attestation"] = {"issuer": "self"}
    return rec


def outcome_record(call: dict[str, Any], action_id: str | None = None, status: str = "succeeded", *,
                   output: Any = None, error: dict[str, Any] | None = None, media_type: str = "application/json",
                   include_content: bool = True, reported_by: str = "executor",
                   observed_at: str | None = None, max_inline: int | None = None) -> dict[str, Any]:
    """A 0.2 outcome record (§6) for a call in ``call`` (the call's record as the log wrote it).

    ``status``: succeeded | failed | uncertain | not_run. The outcome is its own step of the same agent;
    append it to the same log. ``output`` is kept inline unless ``include_content=False``; its digest is
    always written. ``max_inline``: an output whose JSON text is longer than this many characters is left out
    too (the inline output cap of the redaction policy, §4.6); the record then sets ``redacted`` and lists
    ``/outcomes/0/output/content`` in ``omitted``.
    """
    from .ulid import new_ulid

    acts = call.get("actions") or []
    if action_id is None:
        if len(acts) != 1:
            raise ValueError("name the call: this record holds more than one")
        action_id = acts[0]["action_id"]
    if not any(a["action_id"] == action_id for a in acts):
        raise ValueError(f"record {call.get('record_id')} has no call {action_id!r}")
    cs = call["step"]
    out: dict[str, Any] = {}
    left_out = False
    if output is not None:
        out["digest"] = h02(output)
        out["media_type"] = media_type
        size = len(output) if isinstance(output, str) else len(json.dumps(output, default=str, ensure_ascii=False))
        if include_content and (max_inline is None or size <= max_inline):
            out["content"] = output
        else:
            left_out = True
    if error is not None:
        out["error"] = error
    o: dict[str, Any] = {"of": {"record_id": call["record_id"], "digest": record_digest(call), "action_id": action_id},
                         "status": status}
    if out:
        o["output"] = out
    o["observed_at"] = observed_at or utc_now()
    o["reported_by"] = reported_by
    return {
        "map_version": "0.2", "record_id": new_ulid(), "issued_at": utc_now(),
        "step": {"run_id": cs["run_id"], "step_id": f"{cs.get('step_id') or action_id}.outcome",
                 "agent": cs["agent"], "seq": 1, "prev": None},
        "outcomes": [o],
        **({"redacted": True, "omitted": ["/outcomes/0/output/content"]} if left_out else {}),
        "trust_refs": [], "attestation": {"issuer": "self"},
    }


SERIALIZERS: dict[str, Callable[[ActionEvidence], dict[str, Any]]] = {
    "0.2-draft": _serialize_0_2_draft,
    "0.2": _serialize_0_2,
}


def serialize(ev: ActionEvidence, version: str = DRAFT_VERSION) -> dict[str, Any]:
    """The record for ``ev`` in ``version``. Unknown versions are an error, never a silent fallback."""
    try:
        return SERIALIZERS[version](ev)
    except KeyError:
        raise ValueError(f"no serializer for map_version {version!r}; known: {sorted(SERIALIZERS)}") from None


def build_record(*, version: str = DRAFT_VERSION, **kwargs: Any) -> dict[str, Any]:
    """One MAP-Action record: ``serialize(evidence(**kwargs), version)``. Arguments as for ``evidence``.

    Defaults to 0.2-draft: a 0.2 record needs the engine's checks, which ``evidence(...)`` alone does not have.
    """
    return serialize(evidence(**kwargs), version)


class RecordLog:
    """Append-only JSONL log. One log holds one ``map_version``.

    0.2-draft: one hash chain over the file (``prev_hash`` / ``record_hash`` on each record).
    0.2 (§7.1): one chain per agent: the log sets ``step.seq`` and ``step.prev`` (the digest of that agent's
    previous record) as it appends, and refuses a second run or an ``action_id`` already used in the run.
    """

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.prev = "sha256:genesis"
        self.version: str | None = None
        self.run_id: str | None = None
        self.heads: dict[str, tuple[int, str]] = {}  # 0.2: agent_id -> (seq, digest) of its last record
        self.action_ids: set[str] = set()
        self.count = 0  # 0.2: records in the log
        self.root: dict[str, Any] | None = None  # 0.2: the agent block of the first record (the root agent)
        self.closed = False  # 0.2: the log ends with a closing record (§7.5)
        if self.path.exists():
            lines = self.path.read_text().splitlines()
            if lines:
                first = json.loads(lines[0])
                self.version = first.get("map_version")
                if self.version == "0.2":
                    for line in lines:
                        self._note(json.loads(line))
                else:
                    self.prev = json.loads(lines[-1])["record_hash"]

    def _note(self, rec: dict[str, Any]) -> None:
        step = rec["step"]
        self.run_id = step["run_id"]
        self.count += 1
        if self.root is None:
            self.root = dict(step["agent"])
        if rec.get("close") is not None:
            self.closed = True
        self.heads[step["agent"]["agent_id"]] = (step["seq"], record_digest(rec))
        self.action_ids.update(a["action_id"] for a in rec.get("actions") or [])

    def append(self, record: dict[str, Any]) -> dict[str, Any]:
        version = record.get("map_version")
        if self.version is not None and version != self.version:
            raise ValueError(f"this log holds map_version {self.version!r}; got {version!r}")
        self.version = version
        if version == "0.2":
            return self._append_0_2(record)
        record = json.loads(json.dumps({**record, "prev_hash": self.prev}, default=str))  # normalise first
        record["record_hash"] = _hj({k: v for k, v in record.items() if k != "record_hash"})
        with self.path.open("a") as f:
            f.write(json.dumps(record, default=str) + "\n")
        self.prev = record["record_hash"]
        return record

    def _append_0_2(self, record: dict[str, Any]) -> dict[str, Any]:
        rec = json.loads(json.dumps(record, default=str))
        step = rec["step"]
        if self.closed:
            raise ValueError(f"run {self.run_id!r} is closed: no record follows the closing record (§7.5)")
        if self.run_id is not None and step["run_id"] != self.run_id:
            raise ValueError(f"one log holds one run: this one is {self.run_id!r}, got {step['run_id']!r}")
        ids = [a["action_id"] for a in rec.get("actions") or []]
        dup = [a for a in ids if a in self.action_ids] or [a for i, a in enumerate(ids) if a in ids[:i]]
        if dup:
            raise ValueError(f"action_id {dup[0]!r} is already used in run {step['run_id']!r} (§5.1)")
        seq, prev = self.heads.get(step["agent"]["agent_id"], (0, None))
        step["seq"], step["prev"] = seq + 1, prev
        if rec.get("close") is not None:  # the count and heads as the log holds them now (§7.5)
            rec["close"]["records"] = self.count + 1
            rec["close"]["heads"] = [{"agent_id": a, "seq": s_, "digest": d} for a, (s_, d) in sorted(self.heads.items())
                                     if a != step["agent"]["agent_id"]]
        with self.path.open("a") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        self._note(rec)
        return rec


def verify_log(path: str | Path) -> tuple[bool, int, str]:
    """Auditor check: recompute the hash chain(s). Returns (ok, n_records, message)."""
    lines = Path(path).read_text().splitlines()
    if lines and json.loads(lines[0]).get("map_version") == "0.2":
        return _verify_log_0_2(lines)
    prev = "sha256:genesis"
    n = 0
    for n, line in enumerate(lines, 1):
        r = json.loads(line)
        if r.get("prev_hash") != prev:
            return False, n, f"record {n}: prev_hash mismatch"
        body = {k: v for k, v in r.items() if k != "record_hash"}
        # JCS from Dec 2, 2026; sorted JSON before. A record must match one of the two.
        if r.get("record_hash") not in (_hj(body), _h(body)):
            return False, n, f"record {n}: content hash mismatch"
        prev = r["record_hash"]
    return True, n, "ok"


def _verify_log_0_2(lines: list[str]) -> tuple[bool, int, str]:
    """One chain per agent (§7.1): seq counts up from 1, prev is the digest of that agent's previous record."""
    heads: dict[str, tuple[int, str]] = {}
    runs: set[str] = set()
    n = 0
    for n, line in enumerate(lines, 1):
        r = json.loads(line)
        if r.get("map_version") != "0.2":
            return False, n, f"record {n}: map_version {r.get('map_version')!r} in a 0.2 log"
        step = r["step"]
        runs.add(step["run_id"])
        if len(runs) > 1:
            return False, n, f"record {n}: a second run in one log"
        agent = step["agent"]["agent_id"]
        seq, prev = heads.get(agent, (0, None))
        if step["seq"] != seq + 1:
            return False, n, f"record {n}: {agent} seq {step['seq']}, expected {seq + 1}"
        if step["prev"] != prev:
            return False, n, f"record {n}: {agent} prev does not match the digest of its previous record"
        heads[agent] = (step["seq"], record_digest(r))
    return True, n, "ok"


# ---------- receipts (SPEC-0.2-draft §7.4; mactp 0.2.0a2, Dec 15, 2026) ----------
#
# A receipt is the head of each agent's chain when the run is closed: run id, and per agent the seq and digest
# of its last record. Every record's digest is in the next record's ``prev``, so the head digest commits to the
# whole chain. Whoever holds the receipt can tell whether any record was changed, removed or added afterwards;
# that protects against the writer only when someone other than the writer keeps it.

RECEIPT_VERSION = "0.2"


def receipt(path: str | Path, *, issued_at: str | None = None) -> dict[str, Any]:
    """The receipt for the 0.2 log at ``path``: ``{map_receipt, run_id, heads: [{agent_id, seq, digest}], issued_at}``."""
    lines = Path(path).read_text().splitlines() if Path(path).exists() else []
    if not lines:
        raise ValueError(f"{path}: no records, so nothing to commit to")
    heads: dict[str, tuple[int, str]] = {}
    run_id = None
    for line in lines:
        r = json.loads(line)
        if r.get("map_version") != "0.2":
            raise ValueError("receipts are defined for MAP 0.2 logs")
        run_id = r["step"]["run_id"]
        heads[r["step"]["agent"]["agent_id"]] = (r["step"]["seq"], record_digest(r))
    return {"map_receipt": RECEIPT_VERSION, "run_id": run_id,
            "heads": [{"agent_id": a, "seq": s, "digest": d} for a, (s, d) in sorted(heads.items())],
            "issued_at": issued_at or utc_now()}


def verify_receipt(path: str | Path, rcpt: dict[str, Any]) -> tuple[bool, str]:
    """Check the log at ``path`` against a receipt: same run, and for every agent the record at the receipt's
    ``seq`` has the receipt's digest and is that agent's last record. Check the chain itself with ``verify_log``."""
    lines = Path(path).read_text().splitlines() if Path(path).exists() else []
    recs = [json.loads(x) for x in lines]
    if not recs:
        return False, "the log has no records"
    if recs[0].get("map_version") != "0.2":
        return False, "receipts are defined for MAP 0.2 logs"
    run_ids = {r["step"]["run_id"] for r in recs}
    if run_ids != {rcpt.get("run_id")}:
        return False, f"run {sorted(run_ids)} in the log, {rcpt.get('run_id')!r} on the receipt"
    last: dict[str, dict[str, Any]] = {}
    for r in recs:
        last[r["step"]["agent"]["agent_id"]] = r
    want = {h["agent_id"]: h for h in rcpt.get("heads") or []}
    for agent in sorted(set(last) | set(want)):
        if agent not in want:
            return False, f"agent {agent!r} has records but is not on the receipt"
        if agent not in last:
            return False, f"agent {agent!r} is on the receipt but has no records in the log"
        h, r = want[agent], last[agent]
        if r["step"]["seq"] != h["seq"]:
            more = r["step"]["seq"] - h["seq"]
            return False, (f"{agent}: the log ends at seq {r['step']['seq']}, the receipt at {h['seq']} "
                           f"({'records added after the receipt' if more > 0 else 'records missing from the end'})")
        if record_digest(r) != h["digest"]:
            return False, f"{agent}: the last record's digest does not match the receipt (a record was changed)"
    return True, "matches the receipt"


# ---------- the end of a run, checkpoints and log states (SPEC-0.2 §7.5; mactp 0.2.0, Dec 18, 2026) ----------

CLOSE_STATUSES = ("completed", "aborted", "recovered")


def closing_record(run_id: str, agent: dict[str, Any], status: str = "completed", *, closed_by: str = "executor",
                   error: dict[str, Any] | None = None) -> dict[str, Any]:
    """The closing record of a run (§7.5), for the root agent ``agent`` (its ``step.agent`` block).

    ``RecordLog`` fills in ``records`` and ``heads`` (every other agent's last record) when it appends it; append
    it to the run's log and nothing may follow it."""
    from .ulid import new_ulid

    if status not in CLOSE_STATUSES:
        raise ValueError(f"status must be one of {CLOSE_STATUSES}")
    close: dict[str, Any] = {"status": status, "closed_by": closed_by, "records": 0, "heads": []}
    if error is not None:
        close["error"] = error
    return {"map_version": "0.2", "record_id": new_ulid(), "issued_at": utc_now(),
            "step": {"run_id": run_id, "step_id": "close", "agent": dict(agent), "seq": 1, "prev": None},
            "close": close, "trust_refs": [], "attestation": {"issuer": "self"}}


def _records(path: str | Path) -> list[dict[str, Any]]:
    p = Path(path)
    return [json.loads(x) for x in p.read_text().splitlines() if x.strip()] if p.exists() else []


def verify_close(recs: list[dict[str, Any]]) -> tuple[bool, str]:
    """A closing record, if there is one, is last, in the root agent's chain, and matches the log (§7.5)."""
    idx = [i for i, r in enumerate(recs) if r.get("close") is not None]
    if not idx:
        return True, "no closing record"
    i = idx[0]
    r, c = recs[i], recs[i]["close"]
    if i != len(recs) - 1:
        return False, f"record {i + 2} follows the closing record"
    agent = r["step"]["agent"]["agent_id"]
    if agent != recs[0]["step"]["agent"]["agent_id"]:
        return False, "the closing record is not in the root agent's chain"
    if c.get("records") != len(recs):
        return False, f"the closing record says {c.get('records')} records; the log has {len(recs)}"
    last: dict[str, dict[str, Any]] = {}
    for x in recs[:i]:
        last[x["step"]["agent"]["agent_id"]] = x
    want = {h["agent_id"]: h for h in c.get("heads") or []}
    others = {a: x for a, x in last.items() if a != agent}
    if set(want) != set(others):
        return False, "the closing record's heads name other agents than the log holds"
    for a, x in others.items():
        if want[a]["seq"] != x["step"]["seq"] or want[a]["digest"] != record_digest(x):
            return False, f"the closing record's head for {a!r} does not match its last record"
    return True, f"closed ({c.get('status')})"


def verify_checkpoint(path: str | Path, cp: dict[str, Any]) -> tuple[bool, str]:
    """Check a log against a checkpoint taken during the run: for every agent on it, the record at its ``seq``
    has its digest. Records after it are not covered by it (§7.5)."""
    recs = _records(path)
    if not recs or recs[0].get("map_version") != "0.2":
        return False, "checkpoints are defined for MAP 0.2 logs with records"
    if {r["step"]["run_id"] for r in recs} != {cp.get("run_id")}:
        return False, f"the checkpoint is for run {cp.get('run_id')!r}"
    chains: dict[str, dict[int, dict[str, Any]]] = {}
    for r in recs:
        chains.setdefault(r["step"]["agent"]["agent_id"], {})[r["step"]["seq"]] = r
    for h in cp.get("heads") or []:
        r = chains.get(h["agent_id"], {}).get(h["seq"])
        if r is None:
            return False, f"{h['agent_id']}: no record at seq {h['seq']} (records missing)"
        if record_digest(r) != h["digest"]:
            return False, f"{h['agent_id']}: record {h['seq']} differs from the checkpoint (a record was changed)"
    return True, "anchored by the checkpoint up to " + ", ".join(f"{h['agent_id']} seq {h['seq']}" for h in cp.get("heads") or [])


def log_state(path: str | Path, rcpt: dict[str, Any] | None = None) -> dict[str, Any]:
    """``{"state": "complete" | "open" | "broken", "message": ..., "records": n[, "anchored": {agent: seq}]}`` (§7.5).

    ``rcpt``: a receipt (checked against a closed log) or a checkpoint (checked against an open log's prefix)."""
    ok, n, msg = verify_log(path)
    if not ok:
        return {"state": "broken", "message": msg, "records": n}
    recs = _records(path)
    if not recs or recs[0].get("map_version") != "0.2":
        return {"state": "open" if recs else "broken", "message": "log states are defined for MAP 0.2 logs", "records": n}
    cok, cmsg = verify_close(recs)
    if not cok:
        return {"state": "broken", "message": cmsg, "records": n}
    closed = recs[-1].get("close") is not None
    out: dict[str, Any] = {"state": "complete" if closed else "open", "message": cmsg if closed else "not closed", "records": n}
    if rcpt is not None:
        rok, rmsg = verify_receipt(path, rcpt) if closed else verify_checkpoint(path, rcpt)
        if not rok and closed:  # a checkpoint from during the run, given for a closed log
            cok2, cmsg2 = verify_checkpoint(path, rcpt)
            if cok2:
                rok, rmsg = True, cmsg2 + " (a checkpoint; the closing record covers the rest)"
        if not rok:
            return {"state": "broken", "message": rmsg, "records": n}
        out["message"] += f"; {rmsg}"
        if not closed:
            out["anchored"] = {h["agent_id"]: h["seq"] for h in rcpt.get("heads") or []}
    return out


__all__ = ["CLOSE_STATUSES", "closing_record", "log_state", "verify_checkpoint", "verify_close", "DRAFT_VERSION", "MAP_VERSION", "RECEIPT_VERSION", "SERIALIZERS", "RecordLog", "build_record", "chain_confidence",
           "h02", "model_block", "outcome_record", "receipt", "record_digest", "serialize", "utc_now", "verify_log",
           "verify_receipt"]
