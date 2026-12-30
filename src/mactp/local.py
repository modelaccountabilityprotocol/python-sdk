"""``mactp.run(...)``: one call that wires an in-process accountable run (SDK 0.2.0, Dec 13, 2026).

    import mactp
    run = mactp.run("Pay the electricity bill in bill.txt",
                    mandate="MANDATE.md",            # the principal's mandate (path, text or Mandate)
                    key="principal.pem",             # signs it, or verifies it if already signed
                    verifier="openai:gpt-4.1",       # the text check, another model family than the agent's
                    ask=ask_me,                      # how the principal is asked: AskRequest -> AskAnswer
                    log="runs/today/map.jsonl")

Builds the Engine (rules with calls no grant covers deferring to the text, the Verifier able to answer
not_covered, MAP 0.2 records) and returns a started ``Run``. For anything this does not cover, build an
``Engine`` yourself and pass it to ``Run``.

Lives at the top level because it wires both sides: ``client.Run`` and ``server.Engine``.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .client.run import Run
from .server.engine import Engine
from .server.gate import Gate
from .shared.ask import AskResolver
from .shared.mandate import Mandate, effective, load_mandate, parse_mandate_md
from .shared.record import RecordLog
from .shared.signing import Signer, sign, verify


def _mandate(m: Mandate | str | Path) -> Mandate:
    if isinstance(m, Mandate):
        return m
    p = Path(m) if isinstance(m, Path) or (isinstance(m, str) and "\n" not in m and len(m) < 4096) else None
    if p is not None and p.exists():
        if p.suffix == ".json":  # a signed mandate as `mactp mandate sign` writes it
            import json
            return Mandate.from_dict(json.loads(p.read_text()))
        return load_mandate(p)
    if isinstance(m, str) and m.lstrip().startswith("---"):
        return parse_mandate_md(m)
    raise FileNotFoundError(f"no mandate at {m!r} (pass a path, MANDATE.md text or a Mandate)")


def _signer(key: Signer | str | Path | None) -> Signer | None:
    if key is None or isinstance(key, Signer):
        return key
    return Signer.from_pem_file(key)


def _verifier(v: Any):
    from .llm import ModelSpec
    from .server.verifier.llm import Verifier

    if isinstance(v, str):
        v = ModelSpec.parse(v)
    if isinstance(v, ModelSpec):  # a provider spec, or any model through its own complete() (Dec 30)
        return Verifier(v, mode="mandate", escalate=True)
    return v


def run(
    request: str,
    mandate: Mandate | str | Path,
    *,
    key: Signer | str | Path | None = None,
    pubkey: bytes | None = None,
    standing: Mandate | str | Path | None = None,
    verifier: Any = None,
    validator: Any = None,
    ask: AskResolver | None = None,
    escalate: AskResolver | None = None,
    log: RecordLog | str | Path | None = None,
    doer_model: str = "unknown",
    agent_id: str = "assistant",
    run_id: str | None = None,
    min_level: dict[str, int] | None = None,
    receipt: Any = None,
    checkpoint: Any = None,
    roles: Any = None,
    redaction: Any = None,
) -> Run:
    """A started ``Run`` for ``request`` under ``mandate``.

    ``mandate``: the mandate the calls are checked against: a task mandate, or a standing mandate used as
    one. ``standing``: the standing mandate it narrows (default: ``mandate`` itself); a task mandate is
    merged into it with ``effective``.

    Signing. With ``key`` (a ``Signer`` or a PEM file): an unsigned mandate is signed with it, a signed one
    is verified against it. With ``pubkey`` only: the mandate must already be signed by that key. With
    neither there is nothing to authenticate the mandate, which blocks every call; that is an error here.

    ``verifier``: a model spec string (``"openai:gpt-4.1"``), a ``ModelSpec`` (with ``complete=`` for any other
    model, e.g. a Foundry deployment: ``ModelSpec("openai", "gpt-4.1", complete=fn)``) or a Verifier; ``None`` for rules only, in which
    case a call no grant covers escalates. ``ask``: the principal; ``escalate``: the calling agent, asked
    first for an escalation (§8.7). ``log``: a path or ``RecordLog``; ``None`` keeps records in memory only.

    ``receipt``: called with the run's receipt when the run is closed (``run.close()``, or leaving a ``with``
    block): hand it to the principal or a witness, someone other than the log's writer (§7.4).
    ``checkpoint``: called with a receipt of the log so far after every allowed consequential or irreversible call
    (§7.5); required delivery is set by the standing mandate (``record.checkpoint: required``).
    ``redaction``: a ``mactp.shared.redaction.Redaction``: what records write inline (§4.6), e.g.
    ``Redaction(arguments={"iban"})``; the standing mandate's ``record.omit`` can only add to it.
    ``roles``: a ``RoleMap``: the agent this run is for (its id, role and model) and the Verifier that checks it
    (written as ``authorization.by``). Without one, the run's agent is ``agent_id`` holding Accountable and
    Responsible together, and no Verifier is named.
    """
    m = _mandate(mandate)
    st = _mandate(standing) if standing is not None else (m if m.kind == "standing" else None)
    if st is None:
        raise ValueError("a task mandate needs the standing mandate it narrows: pass standing=...")
    if m.kind != "standing" and m.signature is None:
        m = effective(st, m)
    signer = _signer(key)
    if signer is not None:
        pubkey = signer.public_key_pem
        if m.signature is None:
            m = sign(m, signer)
    if pubkey is None:
        raise ValueError("nothing authenticates the mandate: pass key= (to sign it) or pubkey= (if it is signed)")
    if not verify(m, pubkey):
        raise ValueError("the mandate's signature does not verify with this key")
    agent_role, embodiment, verifier_by = "accountable", "agent", None
    if roles is not None:
        roles.check_mandate(m)
        who = roles.responsible
        agent_id, agent_role, embodiment = who.agent_id, who.record_role, who.embodiment
        verifier_by = roles.verifier_by
        if doer_model == "unknown" and who.model:
            doer_model = who.model
    engine = Engine(
        standing=st,
        gate=Gate(),
        verifier=_verifier(verifier),
        validator=validator,
        principal_pubkey=pubkey,
        ask_resolver=ask,
        escalate_resolver=escalate,
        log=RecordLog(log) if isinstance(log, (str, Path)) else log,
        doer_model=doer_model,
        agent_id=agent_id,
        agent_role=agent_role,
        embodiment=embodiment,
        verifier_by=verifier_by,
        redaction=redaction,
        run_id=run_id,
        min_level=min_level,
    )
    if isinstance(log, (str, Path)):
        _save_audit_files(Path(log).parent, request, st, m, pubkey)
    return Run(engine, receipt=receipt, checkpoint=checkpoint, roles=roles).start(request, m, run_id=run_id)


def _save_audit_files(folder: Path, request: str, standing: Mandate, mandate: Mandate, pubkey: bytes) -> None:
    """Beside the log: the signed mandate(s) the records cite (``mandates.jsonl``) and the public key that signed
    them (``keys.json``), so ``mactp audit FOLDER`` can check every ``mandate_ref`` without the agent (0.2.0).
    Lines already there are kept (a resumed run); never the private key."""
    import json

    from .shared.signing import jwk_thumbprint, public_jwk

    folder.mkdir(parents=True, exist_ok=True)
    mpath = folder / "mandates.jsonl"
    have = set()
    if mpath.exists():
        have = {json.loads(x).get("mandate_ref") for x in mpath.read_text().splitlines() if x.strip()}
    with mpath.open("a") as f:
        for ev, md in (("standing", standing), ("task", mandate)):
            if md.signature is None or md.ref in have:
                continue
            have.add(md.ref)
            f.write(json.dumps({"event": ev, "request": request, "standing_id": standing.id,
                                "mandate_ref": md.ref, "mandate": md.to_dict()}, ensure_ascii=False) + "\n")
    kpath = folder / "keys.json"
    doc = json.loads(kpath.read_text()) if kpath.exists() else {
        "note": "Public keys that signed the mandates in this folder. Private keys are never saved.", "keys": {}}
    jwk = public_jwk(pubkey)
    kid = jwk_thumbprint(jwk)
    if kid not in doc.setdefault("keys", {}):
        doc["keys"][kid] = {"alg": "EdDSA", "jwk": jwk, "signer": (mandate.signature or {}).get("signer"),
                            "level": (mandate.signature or {}).get("level", 1)}
        kpath.write_text(json.dumps(doc, indent=1) + "\n")


__all__ = ["run"]
