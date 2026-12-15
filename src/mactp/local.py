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
    if v is None or not isinstance(v, str):
        return v
    from .llm import ModelSpec
    from .server.verifier.llm import Verifier

    return Verifier(ModelSpec.parse(v), mode="mandate", escalate=True)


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
) -> Run:
    """A started ``Run`` for ``request`` under ``mandate``.

    ``mandate``: the mandate the calls are checked against: a task mandate, or a standing mandate used as
    one. ``standing``: the standing mandate it narrows (default: ``mandate`` itself); a task mandate is
    merged into it with ``effective``.

    Signing. With ``key`` (a ``Signer`` or a PEM file): an unsigned mandate is signed with it, a signed one
    is verified against it. With ``pubkey`` only: the mandate must already be signed by that key. With
    neither there is nothing to authenticate the mandate, which blocks every call; that is an error here.

    ``verifier``: a model spec string (``"openai:gpt-4.1"``) or a Verifier; ``None`` for rules only, in which
    case a call no grant covers escalates. ``ask``: the principal; ``escalate``: the calling agent, asked
    first for an escalation (§8.7). ``log``: a path or ``RecordLog``; ``None`` keeps records in memory only.

    ``receipt``: called with the run's receipt when the run is closed (``run.close()``, or leaving a ``with``
    block): hand it to the principal or a witness, someone other than the log's writer (§7.4).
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
        run_id=run_id,
        min_level=min_level,
    )
    return Run(engine, receipt=receipt).start(request, m, run_id=run_id)


__all__ = ["run"]
